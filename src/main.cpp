#include "ElfRewrite.h"

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/BinaryFormat/ELF.h"
#include "llvm/MC/MCAsmInfo.h"
#include "llvm/MC/MCCodeEmitter.h"
#include "llvm/MC/MCContext.h"
#include "llvm/MC/MCDisassembler/MCDisassembler.h"
#include "llvm/MC/MCFixup.h"
#include "llvm/MC/MCInst.h"
#include "llvm/MC/MCInstPrinter.h"
#include "llvm/MC/MCInstrAnalysis.h"
#include "llvm/MC/MCInstrDesc.h"
#include "llvm/MC/MCInstrInfo.h"
#include "llvm/MC/MCRegisterInfo.h"
#include "llvm/MC/MCSubtargetInfo.h"
#include "llvm/MC/MCTargetOptions.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Object/Binary.h"
#include "llvm/Object/ObjectFile.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Triple.h"

using namespace llvm;
using namespace llvm::object;

// Currently for debugging and building purposes
enum class RewriteStatus { Unchanged, Direct, NeedsExpansion, NeedsReview };

struct RewriteEntry {
    uint64_t Address;
    uint64_t OriginalSize;
    uint64_t NewAddress;
    uint64_t NewSize;

    MCInst Original;
    std::vector<MCInst> Replacements;

    RewriteStatus Status;
    std::string Reason;
    uint64_t FileOffset = 0;
    bool HasRelocation = false;
    std::optional<uint64_t> BranchTarget;
    EntryKind Kind = EntryKind::Instruction;
    uint64_t PaddingBefore = 0;
    // One-based slot number; zero means the instruction is outside an IT block.
    unsigned ITSlot = 0;
    unsigned ITBlockLength = 0;
};

struct StoreOpcodes {
    unsigned STRT;
    unsigned STRBT;
    unsigned STRHT;
};

/**
 * Look up the LLVM opcode number by its internal instruction name. Return
 * MII.getNumOpcodes() as a sentinel if the opcode is not available for this target.
 */
static unsigned findOpcodeByName(const MCInstrInfo &MII, StringRef Name) {
    for (unsigned I = 0; I < MII.getNumOpcodes(); ++I) {
        if (MII.getName(I) == Name)
            return I;
    }

    return MII.getNumOpcodes();
}

/**
 * Handle store hardening by checking the opcode, registers and immediate of
 * the original instruction. Supported stores are replaced with their unprivileged
 * STRT/STRBT/STRHT forms; other forms are left pending for review or expansion.
 * The entry records replacement instructions and their total size, not encoded bytes.
 */
static void classifyStore(RewriteEntry &Entry, const MCInstrInfo &MII, const MCRegisterInfo &MRI,
                          const StoreOpcodes &Opcodes) {

    const MCInst &Inst = Entry.Original;
    StringRef OpcodeName = MII.getName(Inst.getOpcode());
    unsigned TargetOpcode = MII.getNumOpcodes();
    int64_t Scale = 1;

    // STM and PUSH store registers in ascending register order. Writeback
    // can be performed using the original base, without a scratch register.
    if (OpcodeName == "t2STMDB_UPD" || OpcodeName == "tSTMIA_UPD" ||
        OpcodeName == "t2STMIA" || OpcodeName == "tPUSH") {
        bool Push = OpcodeName == "tPUSH";
        bool Decrement = Push || OpcodeName == "t2STMDB_UPD";
        bool Writeback = Decrement || OpcodeName == "tSTMIA_UPD";
        unsigned Pred = Push ? 0 : Writeback ? 2 : 1;
        unsigned FirstReg = Pred + 2;

        if (Inst.getNumOperands() <= FirstReg ||
            (!Push && !Inst.getOperand(0).isReg()) ||
            (!Push && Writeback && (!Inst.getOperand(1).isReg() ||
             Inst.getOperand(0).getReg() != Inst.getOperand(1).getReg())) ||
            !Inst.getOperand(Pred).isImm() || !Inst.getOperand(Pred + 1).isReg()) {
            Entry.Status = RewriteStatus::NeedsReview;
            Entry.Reason = "Unexpected multiple-store operand layout";
            return;
        }

        MCRegister Base;
        if (Push) {
            // Narrow PUSH has an implicit SP base, unlike wide STMDB.
            for (unsigned I = 1; I < MRI.getNumRegs(); ++I) {
                if (StringRef(MRI.getName(I)) == "SP") {
                    Base = I;
                    break;
                }
            }
        } else {
            Base = Inst.getOperand(0).getReg();
        }
        if (!Base || StringRef(MRI.getName(Base)) == "PC") {
            Entry.Status = RewriteStatus::NeedsReview;
            Entry.Reason = "Unsupported multiple-store base register";
            return;
        }

        // Reject writeback when the original base is also a stored value.
        // The decoder supplies the list in architectural register order.
        int LastReg = -1;
        for (unsigned I = FirstReg; I < Inst.getNumOperands(); ++I) {
            const MCOperand &Op = Inst.getOperand(I);
            if (!Op.isReg() || !Op.getReg()) {
                Entry.Status = RewriteStatus::NeedsReview;
                Entry.Reason = "Unexpected multiple-store register list";
                return;
            }
            StringRef Name = MRI.getName(Op.getReg());
            int Reg = MRI.getEncodingValue(Op.getReg());
            if (Name == "SP" || Name == "PC" || Reg <= LastReg || Reg > 14 ||
                (Writeback && Op.getReg() == Base)) {
                Entry.Status = RewriteStatus::NeedsReview;
                Entry.Reason = "Unsupported multiple-store register list";
                return;
            }
            LastReg = Reg;
        }

        unsigned Count = Inst.getNumOperands() - FirstReg;
        MCInst Update;
        if (Writeback) {
            bool SP = StringRef(MRI.getName(Base)) == "SP";
            StringRef Name = Decrement ? (SP ? "t2SUBspImm12" : "t2SUBri12")
                                       : (SP ? "t2ADDspImm12" : "t2ADDri12");
            unsigned Opcode = findOpcodeByName(MII, Name);
            if (Opcode == MII.getNumOpcodes()) {
                Entry.Status = RewriteStatus::NeedsReview;
                Entry.Reason = "Missing multiple-store writeback opcode";
                return;
            }
            // ADDW/SUBW update the base without changing the condition flags.
            Update.setOpcode(Opcode);
            Update.addOperand(MCOperand::createReg(Base));
            Update.addOperand(MCOperand::createReg(Base));
            Update.addOperand(MCOperand::createImm(Count * 4));
            Update.addOperand(Inst.getOperand(Pred));
            Update.addOperand(Inst.getOperand(Pred + 1));
        }

        // Allocate descending stack space before storing into it.
        if (Decrement)
            Entry.Replacements.push_back(Update);

        for (unsigned I = 0; I < Count; ++I) {
            MCInst Replacement;
            Replacement.setOpcode(Opcodes.STRT);
            Replacement.addOperand(Inst.getOperand(FirstReg + I));
            Replacement.addOperand(MCOperand::createReg(Base));
            Replacement.addOperand(MCOperand::createImm(I * 4));
            Replacement.addOperand(Inst.getOperand(Pred));
            Replacement.addOperand(Inst.getOperand(Pred + 1));
            Entry.Replacements.push_back(Replacement);
        }
        if (Writeback && !Decrement)
            Entry.Replacements.push_back(Update);

        Entry.NewSize = Entry.Replacements.size() * 4;
        Entry.Status = RewriteStatus::Direct;
        Entry.Reason = "Unprivileged store replacement";
        return;
    }

    // STRD stores two words at consecutive addresses without changing the base.
    if (OpcodeName == "t2STRDi8") {
        if (Inst.getNumOperands() != 6 || !Inst.getOperand(0).isReg() ||
            !Inst.getOperand(1).isReg() || !Inst.getOperand(2).isReg() ||
            !Inst.getOperand(3).isImm() || !Inst.getOperand(4).isImm() ||
            !Inst.getOperand(5).isReg()) {
            Entry.Status = RewriteStatus::NeedsReview;
            Entry.Reason = "Unexpected STRD operand layout";
            return;
        }

        StringRef Source = MRI.getName(Inst.getOperand(0).getReg());
        StringRef Source2 = MRI.getName(Inst.getOperand(1).getReg());
        StringRef Base = MRI.getName(Inst.getOperand(2).getReg());
        if (Source == "SP" || Source == "PC" || Source2 == "SP" ||
            Source2 == "PC" || Base == "PC") {
            Entry.Status = RewriteStatus::NeedsReview;
            Entry.Reason = "Register not permitted by Thumb unprivileged store";
            return;
        }

        // LLVM has already scaled STRD's immediate to bytes. INT32_MIN is #-0.
        int64_t Imm = Inst.getOperand(3).getImm();
        if (Imm == INT32_MIN)
            Imm = 0;
        if (Imm < 0 || Imm > 251 || Imm % 4) {
            Entry.Status = RewriteStatus::NeedsExpansion;
            Entry.Reason = "STRD byte offsets exceed STRT range";
            return;
        }

        for (unsigned I = 0; I < 2; ++I) {
            MCInst Replacement;
            Replacement.setOpcode(Opcodes.STRT);
            Replacement.addOperand(Inst.getOperand(I));
            Replacement.addOperand(Inst.getOperand(2));
            Replacement.addOperand(MCOperand::createImm(Imm + I * 4));
            Replacement.addOperand(Inst.getOperand(4));
            Replacement.addOperand(Inst.getOperand(5));
            Entry.Replacements.push_back(Replacement);
        }
        Entry.NewSize = 8;
        Entry.Status = RewriteStatus::Direct;
        Entry.Reason = "Unprivileged store replacement";
        return;
    }

    if (OpcodeName == "t2STRi12" || OpcodeName == "tSTRi" || OpcodeName == "tSTRspi") {
        TargetOpcode = Opcodes.STRT;
        if (OpcodeName != "t2STRi12")
            Scale = 4;
    } else if (OpcodeName == "t2STRBi12" || OpcodeName == "tSTRBi") {
        TargetOpcode = Opcodes.STRBT;
    } else if (OpcodeName == "t2STRHi12" || OpcodeName == "tSTRHi") {
        TargetOpcode = Opcodes.STRHT;
        if (OpcodeName == "tSTRHi")
            Scale = 2;
    }

    if (TargetOpcode == MII.getNumOpcodes()) {
        // Already-unprivileged stores need no replacement. Leave other forms pending.
        if (OpcodeName != "tHINT" && OpcodeName != "t2HINT" && OpcodeName != "t2STRT" &&
            OpcodeName != "t2STRBT" && OpcodeName != "t2STRHT") {
            Entry.Status = RewriteStatus::NeedsReview;
            Entry.Reason = "Store form not supported yet";
        }
        return;
    }

    // All seven forms have Rt, Rn, immediate, and predicate operands.
    if (Inst.getNumOperands() != 5 || !Inst.getOperand(0).isReg() || !Inst.getOperand(1).isReg() ||
        !Inst.getOperand(2).isImm() || !Inst.getOperand(3).isImm() || !Inst.getOperand(4).isReg()) {
        Entry.Status = RewriteStatus::NeedsReview;
        Entry.Reason = "Unexpected store operand layout";
        return;
    }

    StringRef Source = MRI.getName(Inst.getOperand(0).getReg());
    StringRef Base = MRI.getName(Inst.getOperand(1).getReg());
    if (Source == "SP" || Source == "PC" || Base == "PC") {
        Entry.Status = RewriteStatus::NeedsReview;
        Entry.Reason = "Register not permitted by Thumb unprivileged store";
        return;
    }

    // Narrow stores encode scaled immediates; STRT uses a byte offset.
    int64_t Imm = Inst.getOperand(2).getImm() * Scale;
    if (Imm < 0 || Imm > 255) {
        Entry.Status = RewriteStatus::NeedsExpansion;
        Entry.Reason = "Byte offset exceeds STRT range";
        return;
    }

    MCInst Replacement = Inst;
    Replacement.setOpcode(TargetOpcode);
    Replacement.getOperand(2).setImm(Imm);
    Entry.Replacements = {Replacement};
    Entry.NewSize = 4;
    Entry.Status = RewriteStatus::Direct;
    Entry.Reason = "Unprivileged store replacement";
}

/**
 * Find the immediate operand that represents the PC-relative displacement
 * using LLVM's instruction descriptor. Return -1 if none is found.
 */
static int branchOperand(const MCInst &Inst, const MCInstrInfo &MII) {
    const MCInstrDesc &Desc = MII.get(Inst.getOpcode());
    for (unsigned I = 0; I < Desc.getNumOperands() && I < Inst.getNumOperands(); ++I)
        if (Desc.operands()[I].OperandType == MCOI::OPERAND_PCREL && Inst.getOperand(I).isImm())
            return I;
    return -1;
}

/**
 * Resolve the original target of supported direct Thumb branches and calls
 * using MCInstrAnalysis. Save the target before changing any instruction sizes
 * so it can be mapped to its new address later.
 */
static void classifyBranch(RewriteEntry &Entry, const MCInstrInfo &MII,
                           const MCInstrAnalysis &Analysis) {

    StringRef OpcodeName = MII.getName(Entry.Original.getOpcode());
    if (OpcodeName != "tB" && OpcodeName != "tBcc" && OpcodeName != "t2B" &&
        OpcodeName != "t2Bcc" && OpcodeName != "tBL" && OpcodeName != "tCBZ" &&
        OpcodeName != "tCBNZ")
        return;

    uint64_t Target;
    if (!Analysis.evaluateBranch(Entry.Original, Entry.Address, Entry.OriginalSize, Target)) {
        Entry.Status = RewriteStatus::NeedsReview;
        Entry.Reason = "Could not resolve branch target";
        return;
    }

    Entry.BranchTarget = Target;
}

/**
 * Create a RewriteEntry with the original instruction and its initial layout.
 * Pass stores to classifyStore() and branches/calls to classifyBranch(). A
 * SoftFail is marked for review; the disassembly pass currently rejects it.
 */
static RewriteEntry classifyInstruction(const MCInst &Inst,
                                        MCDisassembler::DecodeStatus DecodeStatus, uint64_t Address,
                                        uint64_t Size, const MCInstrInfo &MII,
                                        const StoreOpcodes &Opcodes, const MCRegisterInfo &MRI,
                                        const MCInstrAnalysis &Analysis) {

    RewriteEntry Entry{Address, Size, Address, Size, Inst, {}, RewriteStatus::Unchanged,
                       ""};

    if (DecodeStatus == MCDisassembler::SoftFail) {
        Entry.Status = RewriteStatus::NeedsReview;
        Entry.Reason = "Decoder reported SoftFail";
    } else {
        const MCInstrDesc &Desc = MII.get(Inst.getOpcode());
        if (Desc.mayStore())
            classifyStore(Entry, MII, MRI, Opcodes);
        if (Desc.isBranch() || Desc.isCall())
            classifyBranch(Entry, MII, Analysis);
    }

    return Entry;
}

/**
 * Print the original instruction using MCInstPrinter along with its LLVM
 * opcode, load/store and control-flow properties, relocation, branch target,
 * and any planned replacement or pending rewrite reason.
 */
static void printInstruction(const RewriteEntry &Entry, const MCInstrInfo &MII,
                             MCInstPrinter &Printer, const MCSubtargetInfo &STI) {

    const MCInstrDesc &Desc = MII.get(Entry.Original.getOpcode());

    outs() << format_hex(Entry.Address, 10) << "  " << MII.getName(Entry.Original.getOpcode())
           << "  ";

    Printer.printInst(&Entry.Original, Entry.Address, "", STI, outs());

    if (Desc.mayStore())
        outs() << "    [STORE]";
    if (Desc.mayLoad())
        outs() << "    [LOAD]";
    if (Desc.isCall())
        outs() << "    [CALL]";
    if (Desc.isReturn())
        outs() << "    [RETURN]";
    if (Desc.isBranch())
        outs() << "    [BRANCH]";
    if (Entry.ITSlot)
        outs() << "    [IT SLOT " << Entry.ITSlot << "/" << Entry.ITBlockLength << "]";
    if (Entry.HasRelocation)
        outs() << "    [LINKER RELOCATION]";
    if (Entry.BranchTarget)
        outs() << "    [TARGET: " << format_hex(*Entry.BranchTarget, 10) << "]";

    if (!Entry.Replacements.empty()) {
        for (const MCInst &Replacement : Entry.Replacements) {
            outs() << "\n    -> ";
            Printer.printInst(&Replacement, Entry.Address, "", STI, outs());
            outs() << " [DIRECT]";
        }
    } else if (Entry.Status == RewriteStatus::NeedsExpansion ||
               Entry.Status == RewriteStatus::NeedsReview) {
        outs() << "\n    -> [PENDING: " << Entry.Reason << "]";
    }

    outs() << "\n";
}

/**
 * Walk the executable .text section using the ARM mapping symbols to separate
 * Thumb instructions from embedded data. Classify each decoded instruction
 * and record the original file offset for copying its bytes later. Instructions
 * with linker relocations retain their original encoding and size.
 */
static std::vector<RewriteEntry>
disassembleSections(const ObjectFile &Obj, MCDisassembler &Disassembler, const MCInstrInfo &MII,
                    MCInstPrinter &Printer, const MCSubtargetInfo &STI, const StoreOpcodes &Opcodes,
                    const MCRegisterInfo &MRI, const MCInstrAnalysis &Analysis,
                    const std::vector<MappingSymbol> &Mappings,
                    const std::unordered_map<uint64_t, unsigned> &Relocs, ExitOnError &ExitOnErr) {

    std::vector<RewriteEntry> Rewrites;

    for (SectionRef Section : Obj.sections()) {
        if (!Section.isText() || Section.getSize() == 0)
            continue;

        StringRef Name = ExitOnErr(Section.getName());
        StringRef Contents = ExitOnErr(Section.getContents());

        outs() << "\n=== " << Name << " ===\n";

        ArrayRef<uint8_t> Bytes(reinterpret_cast<const uint8_t *>(Contents.data()),
                                Contents.size());

        uint64_t BaseAddress = Section.getAddress();
        // Contents.data is the current section's bytes
        // Contents.data points to this section inside the original ELF.
        uint64_t SectionFileOffset = Contents.data() - Obj.getData().data();
        uint64_t Offset = 0;

        unsigned MappingIndex = 0;
        unsigned ITRemaining = 0;
        unsigned ITLength = 0;
        while (Offset < Bytes.size()) {
            // Mapping symbols describe intervals, not individual instructions.
            while (MappingIndex + 1 < Mappings.size() &&
                   Mappings[MappingIndex + 1].Address <= Offset)
                ++MappingIndex;
            uint64_t RegionEnd = MappingIndex + 1 < Mappings.size()
                                     ? Mappings[MappingIndex + 1].Address
                                     : Bytes.size();

            if (Mappings[MappingIndex].Kind == EntryKind::Data) {
                if (ITRemaining) {
                    errs() << "IT block crosses into embedded data\n";
                    return {};
                }
                uint64_t Size = RegionEnd - Offset;
                RewriteEntry Entry{
                    Offset, Size, Offset, Size, MCInst(), {}, RewriteStatus::Unchanged,
                    ""};
                Entry.Kind = EntryKind::Data;
                Entry.FileOffset = SectionFileOffset + Offset;
                Rewrites.push_back(Entry);
                outs() << format_hex(Offset, 10) << "  [DATA: " << Size << " bytes]\n";
                Offset = RegionEnd;
                continue;
            }

            if (Offset % 2 || RegionEnd - Offset < 2) {
                errs() << "Invalid Thumb mapping boundary\n";
                return {};
            }
            MCInst Inst;
            uint64_t Size = 0;

            auto Status = Disassembler.getInstruction(
                Inst, Size, Bytes.slice(Offset, RegionEnd - Offset), BaseAddress + Offset, nulls());

            if (Status != MCDisassembler::Success || Size == 0 || Size > RegionEnd - Offset) {
                outs() << format_hex(BaseAddress + Offset, 10) << "  <decode failed>\n";
                return {};
            }

            Rewrites.push_back(classifyInstruction(Inst, Status, BaseAddress + Offset, Size, MII,
                                                   Opcodes, MRI, Analysis));
            Rewrites.back().FileOffset = SectionFileOffset + Offset;

            // IT's raw four-bit mask specifies how many instructions follow.
            // Use the encoding rather than LLVM's internal mask representation.
            if (MII.getName(Inst.getOpcode()) == "t2IT") {
                unsigned Mask = Bytes[Offset] & 0xf;
                if (ITRemaining || Size != 2 || !Mask) {
                    errs() << "Invalid IT block at " << format_hex(Offset, 10) << "\n";
                    return {};
                }
                ITLength = 4;
                while (!(Mask & 1)) {
                    --ITLength;
                    Mask >>= 1;
                }
                ITRemaining = ITLength;
            } else if (ITRemaining) {
                Rewrites.back().ITSlot = ITLength - ITRemaining + 1;
                Rewrites.back().ITBlockLength = ITLength;
                --ITRemaining;
            }

            if (Relocs.count(BaseAddress + Offset)) {
                Rewrites.back().BranchTarget.reset();
                Rewrites.back().HasRelocation = true;
                // Do not change an instruction that still needs a linker patch.
                Rewrites.back().Replacements.clear();
                Rewrites.back().NewSize = Size;
                Rewrites.back().Status = RewriteStatus::Unchanged;
                Rewrites.back().Reason = "Preserved linker relocation";
            }

            printInstruction(Rewrites.back(), MII, Printer, STI);
            Offset += Size;
        }
        if (ITRemaining) {
            errs() << "Incomplete IT block at end of .text\n";
            return {};
        }
    }

    return Rewrites;
}

/**
 * Check that the rewrite entries cover all of .text and its relocation sites.
 * Preserve IT instructions and their slots; reject direct branches into the
 * middle of an IT block, unsupported relocations, table branches and other
 * PC-dependent references that the current rewrite pass cannot repair.
 * Relocated BL/B.W instructions keep their original addend for the linker.
 */
static bool validateInstructions(std::vector<RewriteEntry> &Rewrites, const ElfLayout &Layout,
                                 const std::unordered_map<uint64_t, unsigned> &Relocs,
                                 const MCInstrInfo &MII, const MCRegisterInfo &MRI,
                                 const MCInstrAnalysis &Analysis, const MCSubtargetInfo &STI) {
    uint64_t End = 0;
    unsigned SeenRelocs = 0;
    std::unordered_set<uint64_t> ITSlots;
    for (const RewriteEntry &Entry : Rewrites)
        if (Entry.ITSlot)
            ITSlots.insert(Entry.Address);

    for (RewriteEntry &Entry : Rewrites) {
        if (Entry.Address != End)
            return fail("Non-contiguous instruction stream");
        End += Entry.OriginalSize;
        if (Entry.Kind == EntryKind::Data) {
            // Data relocations patch a four-byte word, not an MCInst.
            for (uint64_t I = Entry.Address; I < End; ++I) {
                auto It = Relocs.find(I);
                if (It == Relocs.end())
                    continue;
                ++SeenRelocs;
                if (I + 4 > End ||
                    (It->second != ELF::R_ARM_ABS32 && It->second != ELF::R_ARM_REL32 &&
                     It->second != ELF::R_ARM_PREL31))
                    return fail("Unsupported embedded-data relocation");
            }
            continue;
        }
        const MCInst &Inst = Entry.Original;
        StringRef Name = MII.getName(Inst.getOpcode());
        auto It = Relocs.find(Entry.Address);

        // The IT instruction itself must be copied without changing its mask.
        if (Name == "t2IT") {
            if (!Entry.Replacements.empty() || Entry.NewSize != Entry.OriginalSize ||
                It != Relocs.end())
                return fail("Cannot modify or relocate an IT instruction");
            continue;
        }
        if (Name == "t2TBB" || Name == "t2TBH") {
            errs() << "Unsupported table branch: " << Name << " at "
                   << format_hex(Entry.Address, 10) << "\n";
            return false;
        }
        if (Entry.BranchTarget && ITSlots.count(*Entry.BranchTarget)) {
            errs() << "Direct branch into IT block at " << format_hex(Entry.Address, 10)
                   << " -> " << format_hex(*Entry.BranchTarget, 10) << "\n";
            return false;
        }

        if (Entry.ITSlot) {
            // An unchanged IT mask must still cover exactly the original slots.
            if (Entry.Replacements.size() > 1) {
                errs() << "Cannot expand instruction inside IT block: " << Name << " at "
                       << format_hex(Entry.Address, 10) << "\n";
                return false;
            }
            if (!Entry.Replacements.empty() && Entry.Reason != "Unprivileged store replacement")
                return fail("Unsupported replacement inside IT block");

            const MCInstrDesc &Desc = MII.get(Inst.getOpcode());
            bool ChangesPC = Desc.isBranch() || Desc.isCall() || Desc.isReturn() ||
                             Entry.BranchTarget.has_value();
            for (const MCOperand &Op : Inst)
                if (Op.isReg() && Op.getReg() && StringRef(MRI.getName(Op.getReg())) == "PC")
                    ChangesPC = true;

            // Only the last slot can transfer control. Explicitly conditional
            // B encodings and CBZ/CBNZ are not supported inside IT blocks.
            if ((ChangesPC && Entry.ITSlot != Entry.ITBlockLength) ||
                Name == "tBcc" || Name == "t2Bcc" || Name == "tCBZ" || Name == "tCBNZ") {
                errs() << "Unsupported control flow inside IT block: " << Name << " at "
                       << format_hex(Entry.Address, 10) << "\n";
                return false;
            }
        }

        if (It != Relocs.end()) {
            ++SeenRelocs;
            unsigned Type = It->second;
            bool Mov = (Type == ELF::R_ARM_THM_MOVW_ABS_NC && Name == "t2MOVi16") ||
                       (Type == ELF::R_ARM_THM_MOVT_ABS && Name == "t2MOVTi16");
            bool Branch = (Type == ELF::R_ARM_THM_CALL && Name == "tBL") ||
                          (Type == ELF::R_ARM_THM_JUMP24 && Name == "t2B") ||
                          (Type == ELF::R_ARM_THM_JUMP19 && Name == "t2Bcc");
            int Op = branchOperand(Inst, MII);
            if (Entry.OriginalSize != 4 || (!Mov && !Branch) ||
                (Branch && (Op < 0 || Inst.getOperand(Op).getImm() != -4)))
                return fail(
                    "Unsupported instruction relocation (including narrow relocated branches)");
            continue;
        }
        if (Entry.BranchTarget)
            continue;
        if (Entry.Reason == "Could not resolve branch target" || branchOperand(Inst, MII) >= 0 ||
            Name.contains("ADR") || Name.contains("pci") ||
            Analysis.evaluateMemoryOperandAddress(Inst, &STI, Entry.Address, Entry.OriginalSize)) {
            errs() << "Unsupported PC-relative reference: " << Name << " at "
                   << format_hex(Entry.Address, 10) << "\n";
            return false;
        }
	// Allow load-multiple instructions that restore PC rather
	// than use PC to calculate a memory address.
	for (const MCOperand &Op : Inst) {
	    if (Op.isReg() && Op.getReg() &&
		StringRef(MRI.getName(Op.getReg())) == "PC" &&
		Name != "tPOP" &&
		Name != "t2LDMIA_RET" &&
		Name != "t2LDMIA_UPD") {

		errs() << "Unsupported explicit PC operand: "
		       << Name << " at "
		       << format_hex(Entry.Address, 10) << "\n";

		return false;
	    }
	}
    }
    if (End != Layout.Sections[Layout.TextIndex].Size || SeenRelocs != Relocs.size())
        return fail("Incomplete .text decoding or relocation coverage");
    return true;
}

/**
 * Plan four-byte encodings for narrow B/Bcc instructions with known targets.
 * Do this before calculating the new layout so every later address accounts
 * for the extra bytes. The actual branch operands are repaired in widenBranches().
 */
static void planWidenBranches(std::vector<RewriteEntry> &Rewrites, const MCInstrInfo &MII) {
    for (RewriteEntry &Entry : Rewrites) {
        if (Entry.Kind == EntryKind::Data)
            continue;
        StringRef Name = MII.getName(Entry.Original.getOpcode());
        if (Entry.BranchTarget && (Name == "tB" || Name == "tBcc")) {
            Entry.NewSize = 4;
            Entry.Status = RewriteStatus::NeedsExpansion;
            Entry.Reason = "Branch widening planned";
        }
    }
}

/**
 * Compute the new section-relative addresses after all size changes are planned.
 * Preserve data alignment by inserting padding before data regions, and map
 * each instruction start, every embedded data byte, and the original .text end.
 * The end mapping is also used later to repair symbol sizes.
 */
static AddressMap calculateLayout(std::vector<RewriteEntry> &Rewrites, uint64_t DataAlignment) {
    AddressMap Map;
    uint64_t NewAddress = Rewrites.front().Address;
    uint64_t OldEnd = 0;

    for (RewriteEntry &Entry : Rewrites) {
        Entry.PaddingBefore = 0;
        if (Entry.Kind == EntryKind::Data) {
            // Preserve the original alignment of every byte in this data region.
            // Insert padding before the region, not inside the original data.
            Entry.PaddingBefore =
                (Entry.Address % DataAlignment + DataAlignment - NewAddress % DataAlignment) %
                DataAlignment;
            NewAddress += Entry.PaddingBefore;
        }
        Entry.NewAddress = NewAddress;
        if (Entry.OriginalSize != 0) {
            Map[Entry.Address] = NewAddress;
            if (Entry.Kind == EntryKind::Data) {
                // Symbols and relocations can reference bytes inside a data region.
                for (uint64_t I = 1; I < Entry.OriginalSize; ++I)
                    Map[Entry.Address + I] = NewAddress + I;
            }
            OldEnd = Entry.Address + Entry.OriginalSize;
        }
        NewAddress += Entry.NewSize;
    }
    Map[OldEnd] = NewAddress;
    return Map;
}

/**
 * Repair direct branch and call displacements using the new address map.
 * Widen narrow B/Bcc instructions and update already-wide branches and CBZ/CBNZ.
 * Require the target to be an instruction boundary and the new displacement
 * to fit its encoding before recording a single replacement instruction.
 */
static bool widenBranches(std::vector<RewriteEntry> &Rewrites, const AddressMap &Map,
                          const MCInstrInfo &MII) {

    unsigned WideB = findOpcodeByName(MII, "t2B");
    unsigned WideBcc = findOpcodeByName(MII, "t2Bcc");
    std::unordered_set<uint64_t> InstructionStarts;
    for (const RewriteEntry &Entry : Rewrites)
        if (Entry.Kind == EntryKind::Instruction)
            InstructionStarts.insert(Entry.Address);
    for (RewriteEntry &Entry : Rewrites) {
        if (!Entry.BranchTarget)
            continue;

        auto It = Map.find(*Entry.BranchTarget);
        // Data bytes are mapped too, but they are not valid branch destinations.
        if (It == Map.end() || !InstructionStarts.count(*Entry.BranchTarget)) {
            errs() << "Unmapped branch target at " << format_hex(Entry.Address, 10) << "\n";
            return false;
        }

        // The PC used by these Thumb branches is the instruction address + 4.
        int64_t Displacement = int64_t(It->second) - (int64_t(Entry.NewAddress) + 4);
        StringRef Name = MII.getName(Entry.Original.getOpcode());
        unsigned TargetOpcode = Entry.Original.getOpcode();
        if (Name == "tB")
            TargetOpcode = WideB;
        else if (Name == "tBcc")
            TargetOpcode = WideBcc;

        bool Conditional = Name == "tBcc" || Name == "t2Bcc";
        bool CompareBranch = Name == "tCBZ" || Name == "tCBNZ";
        int64_t Min = CompareBranch ? 0 : Conditional ? -1048576 : -16777216;
        int64_t Max = CompareBranch ? 126 : Conditional ? 1048574 : 16777214;
        int Operand = branchOperand(Entry.Original, MII);
        if (Displacement % 2 || Displacement < Min || Displacement > Max ||
            TargetOpcode == MII.getNumOpcodes() || Operand < 0) {
            errs() << "Unsupported branch displacement at " << format_hex(Entry.Address, 10)
                   << "\n";
            return false;
        }

        MCInst Replacement = Entry.Original;
        Replacement.setOpcode(TargetOpcode);
        Replacement.getOperand(Operand).setImm(Displacement);
        Entry.Replacements = {Replacement};
        Entry.Status = RewriteStatus::Direct;
        Entry.Reason = "Branch target repaired";
    }
    return true;
}

/**
 * Encode a replacement instruction and append its bytes. Verify the complete
 * instruction stream separately so the decoder sees the original IT masks.
 */
static bool emitInstruction(const MCInst &Inst, uint64_t Address, uint64_t ExpectedSize,
                            MCCodeEmitter &Emitter, MCInstPrinter &Printer,
                            const MCSubtargetInfo &STI, std::vector<char> &CodeBytes) {
    SmallVector<char, 4> Encoded;
    SmallVector<MCFixup, 4> Fixups;
    Emitter.encodeInstruction(Inst, Encoded, Fixups, STI);

    if (!Fixups.empty() || Encoded.size() != ExpectedSize) {
        errs() << "Cannot encode instruction at " << format_hex(Address, 10) << "\n";
        return false;
    }

    outs() << format_hex(Address, 10) << "  ";
    Printer.printInst(&Inst, Address, "", STI, outs());
    outs() << "    [";
    for (char Byte : Encoded)
        outs() << " " << format_hex_no_prefix(static_cast<uint8_t>(Byte), 2);
    outs() << " ]\n";

    CodeBytes.insert(CodeBytes.end(), Encoded.begin(), Encoded.end());
    return true;
}

/**
 * Decode every emitted instruction in order using a fresh disassembler. IT
 * instructions establish the predicates of later instructions, even when
 * those instructions were copied rather than re-encoded. Skip mapped data
 * and padding before data (which cannot occur inside a validated IT block).
 */
static bool verifyEncodedInstructions(const std::vector<RewriteEntry> &Rewrites,
                                      const AddressMap &Map,
                                      const std::vector<char> &CodeBytes,
                                      MCDisassembler &Disassembler,
                                      const MCInstrAnalysis &Analysis,
                                      const MCInstrInfo &MII) {
    ArrayRef<uint8_t> Bytes(reinterpret_cast<const uint8_t *>(CodeBytes.data()),
                            CodeBytes.size());
    for (const RewriteEntry &Entry : Rewrites) {
        if (Entry.Kind == EntryKind::Data)
            continue;
        if (Entry.NewAddress > Bytes.size() || Entry.NewSize > Bytes.size() - Entry.NewAddress)
            return fail("Encoded instruction is outside .text");

        uint64_t Address = Entry.NewAddress;
        uint64_t End = Address + Entry.NewSize;
        size_t Count = std::max<size_t>(1, Entry.Replacements.size());
        for (size_t I = 0; I < Count; ++I) {
            const MCInst &Expected = Entry.Replacements.empty()
                                         ? Entry.Original : Entry.Replacements[I];
            uint64_t Size = Count == 1 ? Entry.NewSize : MII.get(Expected.getOpcode()).getSize();
            if (!Size || Size > End - Address)
                return fail("Invalid replacement instruction size");
            MCInst Decoded;
            uint64_t DecodedSize = 0;
            auto Status = Disassembler.getInstruction(
                Decoded, DecodedSize, Bytes.slice(Address, Size),
                Address, nulls());

            if (Status != MCDisassembler::Success || DecodedSize != Size ||
                Decoded.getOpcode() != Expected.getOpcode() ||
                Decoded.getNumOperands() != Expected.getNumOperands()) {
                errs() << "Encoded instruction mismatch: " << MII.getName(Expected.getOpcode())
                       << " at " << format_hex(Address, 10) << "\n";
                return false;
            }

            // Includes the predicate operands and any context-dependent flag operands.
            for (unsigned J = 0; J < Expected.getNumOperands(); ++J) {
                const MCOperand &A = Expected.getOperand(J);
                const MCOperand &B = Decoded.getOperand(J);
                if ((A.isImm() && (!B.isImm() || A.getImm() != B.getImm())) ||
                    (A.isReg() && (!B.isReg() || A.getReg() != B.getReg()))) {
                    errs() << "Encoded operand mismatch: " << MII.getName(Expected.getOpcode())
                           << " operand " << J << " at " << format_hex(Address, 10) << "\n";
                    return false;
                }
            }

            if (Entry.BranchTarget) {
                auto It = Map.find(*Entry.BranchTarget);
                uint64_t DecodedTarget = 0;
                if (It == Map.end() ||
                    !Analysis.evaluateBranch(Decoded, Address, DecodedSize, DecodedTarget) ||
                    DecodedTarget != It->second) {
                    errs() << "Encoded branch target mismatch at "
                           << format_hex(Address, 10) << "\n";
                    return false;
                }
            }
            Address += Size;
        }
        if (Address != End)
            return fail("Replacement sequence size mismatch");
    }
    outs() << "Verified encoded instruction stream\n";
    return true;
}

/**
 * Build the new .text byte stream in memory according to the planned layout.
 * Insert Thumb NOPs for padding, copy embedded data and unchanged instructions
 * from the original ELF, and encode replacements with emitInstruction().
 * Keep linker addends in unchanged bytes until the ELF repair pass.
 */
static bool encodeInMemory(const std::vector<RewriteEntry> &Rewrites,
                           StringRef OriginalBytes, MCCodeEmitter &Emitter,
                           const MCInstrInfo &MII, MCInstPrinter &Printer,
                           const MCSubtargetInfo &STI, std::vector<char> &CodeBytes) {

    CodeBytes.clear();

    for (const RewriteEntry &Entry : Rewrites) {
        // Padding before a data region is Thumb NOPs, not part of the pool.
        if (Entry.PaddingBefore % 2)
            return false;
        for (uint64_t I = 0; I < Entry.PaddingBefore; I += 2) {
            CodeBytes.push_back(0x00);
            CodeBytes.push_back(static_cast<char>(0xbf));
        }
        if (CodeBytes.size() != Entry.NewAddress)
            return false;
        if (Entry.Kind == EntryKind::Data)
            outs() << "Data: " << format_hex(Entry.Address, 10) << " -> "
                   << format_hex(Entry.NewAddress, 10) << " (" << Entry.OriginalSize << " bytes, "
                   << Entry.PaddingBefore << " padding bytes)\n";

        if (Entry.BranchTarget && Entry.Replacements.empty())
            return false;
        // Preserve embedded data and unchanged instructions, including addends.
        if (Entry.Replacements.empty() && Entry.OriginalSize != 0) {
            if (Entry.NewSize != Entry.OriginalSize ||
                Entry.FileOffset + Entry.OriginalSize > OriginalBytes.size())
                return false;
            StringRef Raw = OriginalBytes.substr(Entry.FileOffset, Entry.OriginalSize);
            CodeBytes.insert(CodeBytes.end(), Raw.begin(), Raw.end());
            continue;
        }
        // Emit each replacement at its own address within the planned entry.
        size_t Count = std::max<size_t>(1, Entry.Replacements.size());
        uint64_t End = Entry.NewAddress + Entry.NewSize;
        for (size_t I = 0; I < Count; ++I) {
            const MCInst &Inst = Entry.Replacements.empty()
                                     ? Entry.Original : Entry.Replacements[I];
            uint64_t Size = Count == 1 ? Entry.NewSize : MII.get(Inst.getOpcode()).getSize();
            if (!Size || CodeBytes.size() > End || Size > End - CodeBytes.size())
                return fail("Invalid replacement instruction size");
            if (!emitInstruction(Inst, CodeBytes.size(), Size, Emitter, Printer, STI, CodeBytes))
                return false;
        }
        if (CodeBytes.size() != End)
            return fail("Replacement sequence size mismatch");
    }

    outs() << "Total encoded .text bytes: " << CodeBytes.size() << "\n";
    return true;
}

/**
 * Print the original and new addresses of each resolved branch and its target.
 * This is a debugging aid for checking the address map and branch widening.
 */
static void printBranchMappings(const std::vector<RewriteEntry> &Rewrites, const AddressMap &Map) {

    for (const RewriteEntry &Entry : Rewrites) {
        if (!Entry.BranchTarget)
            continue;

        auto It = Map.find(*Entry.BranchTarget);
        if (It == Map.end()) {
            outs() << "Branch target not mapped: " << format_hex(*Entry.BranchTarget, 10) << "\n";
            continue;
        }

        outs() << "Branch: " << format_hex(Entry.Address, 10) << " -> "
               << format_hex(Entry.NewAddress, 10)
               << "\nTarget: " << format_hex(*Entry.BranchTarget, 10) << " -> "
               << format_hex(It->second, 10) << "\n";
    }
}

/**
 * Summarize static store coverage and IT preservation after a successful rewrite.
 * Keep already-unprivileged stores separate from stores we cannot harden yet.
 */
static void printRewriteSummary(const std::vector<RewriteEntry> &Rewrites,
                                const MCInstrInfo &MII) {
    unsigned StoreCount = 0;
    unsigned UnsupportedCount = 0;
    unsigned AlreadyUnprivileged = 0;
    unsigned ITStoreCount = 0;
    unsigned ITBlockCount = 0;
    std::map<std::pair<std::string, std::string>, unsigned> UnsupportedStores;

    for (const RewriteEntry &Entry : Rewrites) {
        if (Entry.Kind != EntryKind::Instruction)
            continue;

        unsigned Opcode = Entry.Original.getOpcode();
        StringRef Name = MII.getName(Opcode);
        if (Name == "t2IT")
            ++ITBlockCount;

        // LLVM marks some hints (including NOP) as mayStore, but they are not stores.
        if (!MII.get(Opcode).mayStore() || Name == "tHINT" || Name == "t2HINT")
            continue;

        if (!Entry.Replacements.empty() && Entry.Reason == "Unprivileged store replacement") {
            ++StoreCount;
            if (Entry.ITSlot)
                ++ITStoreCount;
        } else if (Name == "t2STRT" || Name == "t2STRBT" || Name == "t2STRHT") {
            ++AlreadyUnprivileged;
        } else {
            ++UnsupportedCount;
            ++UnsupportedStores[{Name.str(), Entry.Reason}];
        }
    }

    outs() << "Total stores: " << StoreCount + UnsupportedCount + AlreadyUnprivileged << "\n";
    outs() << "Rewritten stores: " << StoreCount << "\n";
    outs() << "Unchanged stores: " << UnsupportedCount + AlreadyUnprivileged << "\n";
    outs() << "Already-unprivileged stores: " << AlreadyUnprivileged << "\n";
    outs() << "Unsupported stores: " << UnsupportedCount << "\n";
    for (const auto &Store : UnsupportedStores)
        outs() << "  " << Store.first.first << ": " << Store.second
               << " (" << Store.first.second << ")\n";
    outs() << "Preserved IT blocks: " << ITBlockCount << "\n";
    outs() << "Rewritten stores inside IT blocks: " << ITStoreCount << "\n";
}

/**
 * Set up LLVM MC for Cortex-M4, read the input ELF and run the rewriting
 * pipeline. Collect mapping symbols and relocations, decode and validate
 * .text, plan size changes, calculate the new layout, repair branches, encode
 * the new bytes, verify the instruction stream, and write the repaired ELF
 * to a separate output file.
 */
int main(int argc, char **argv) {
    if (argc != 3) {
        errs() << "Usage: " << argv[0] << " <input ARM ELF/object> <output ELF/object>\n";
        return 1;
    }

    if (StringRef(argv[1]) == StringRef(argv[2])) {
        errs() << "Input and output must be different files\n";
        return 1;
    }

    LLVMInitializeARMTargetInfo();
    LLVMInitializeARMTargetMC();
    LLVMInitializeARMDisassembler();

    ExitOnError ExitOnErr;
    ExitOnErr.setBanner("binary-silhouette: ");

    auto Binary = ExitOnErr(createBinary(argv[1]));
    auto *Obj = dyn_cast<ObjectFile>(Binary.getBinary());
    if (!Obj) {
        errs() << "Input is not an object/ELF file\n";
        return 1;
    }

    // Architecture setup
    Triple TT("thumbv7em-none-eabi");
    const std::string CPU = "cortex-m4";
    const std::string Features = "";

    std::string Error;
    const Target *TheTarget = TargetRegistry::lookupTarget(TT, Error);
    if (!TheTarget) {
        errs() << Error << "\n";
        return 1;
    }

    MCTargetOptions Options;

    std::unique_ptr<MCRegisterInfo> MRI(TheTarget->createMCRegInfo(TT));
    std::unique_ptr<MCInstrInfo> MII(TheTarget->createMCInstrInfo());
    std::unique_ptr<MCSubtargetInfo> STI(TheTarget->createMCSubtargetInfo(TT, CPU, Features));
    if (!MRI || !MII || !STI) {
        errs() << "Failed to initialize LLVM MC target information\n";
        return 1;
    }
    std::unique_ptr<MCAsmInfo> MAI(TheTarget->createMCAsmInfo(*MRI, TT, Options));

    if (!MAI) {
        errs() << "Failed to initialize LLVM MC target information\n";
        return 1;
    }

    StoreOpcodes Opcodes{findOpcodeByName(*MII, "t2STRT"), findOpcodeByName(*MII, "t2STRBT"),
                         findOpcodeByName(*MII, "t2STRHT")};

    if (Opcodes.STRT == MII->getNumOpcodes() || Opcodes.STRBT == MII->getNumOpcodes() ||
        Opcodes.STRHT == MII->getNumOpcodes()) {
        errs() << "Could not find all ARM unprivileged store opcodes\n";
        return 1;
    }

    MCContext Ctx(TT, MAI.get(), MRI.get(), STI.get());

    std::unique_ptr<MCDisassembler> Disassembler(TheTarget->createMCDisassembler(*STI, Ctx));

    std::unique_ptr<MCInstPrinter> Printer(
        TheTarget->createMCInstPrinter(TT, MAI->getAssemblerDialect(), *MAI, *MII, *MRI));

    std::unique_ptr<MCCodeEmitter> Emitter(TheTarget->createMCCodeEmitter(*MII, Ctx));

    if (!Disassembler || !Printer || !Emitter) {
        errs() << "Failed to create ARM disassembler/printer\n";
        return 1;
    }

    std::unique_ptr<MCInstrAnalysis> Analysis(TheTarget->createMCInstrAnalysis(MII.get()));

    if (!Analysis)
        return 1;

    ElfLayout Layout;
    if (!readElfLayout(*Obj, Layout, ExitOnErr) || !collectMappingSymbols(Obj->getData(), Layout))
        return 1;
    std::unordered_map<uint64_t, unsigned> Relocs;
    if (!collectTextRelocations(Obj->getData(), Layout, Relocs))
        return 1;

    std::vector<RewriteEntry> Rewrites =
        disassembleSections(*Obj, *Disassembler, *MII, *Printer, *STI, Opcodes, *MRI, *Analysis,
                            Layout.Mappings, Relocs, ExitOnErr);

    if (Rewrites.empty() ||
        !validateInstructions(Rewrites, Layout, Relocs, *MII, *MRI, *Analysis, *STI))
        return 1;

    planWidenBranches(Rewrites, *MII);
    uint64_t DataAlignment = std::max<uint64_t>(4, Layout.Sections[Layout.TextIndex].Align);
    AddressMap Map = calculateLayout(Rewrites, DataAlignment);
    if (!widenBranches(Rewrites, Map, *MII))
        return 1;
    printBranchMappings(Rewrites, Map);

    std::vector<char> CodeBytes;
    if (!encodeInMemory(Rewrites, Obj->getData(), *Emitter, *MII, *Printer, *STI, CodeBytes))
        return 1;

    // Do not reuse the input decoder: the verification pass starts with empty IT state.
    std::unique_ptr<MCDisassembler> VerifyDisassembler(TheTarget->createMCDisassembler(*STI, Ctx));
    if (!VerifyDisassembler ||
        !verifyEncodedInstructions(Rewrites, Map, CodeBytes, *VerifyDisassembler, *Analysis, *MII))
        return 1;

    if (!writeElf(argv[2], *Obj, CodeBytes, Layout, Map))
        return 1;

    printRewriteSummary(Rewrites, *MII);
    return 0;
}