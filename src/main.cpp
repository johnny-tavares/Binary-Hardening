#include <algorithm>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <unordered_map>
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
enum class RewriteStatus {
    Unchanged,
    Direct,
    NeedsExpansion,
    NeedsReview
};

struct RewriteEntry {
    uint64_t Address;
    uint64_t OriginalSize;
    uint64_t NewAddress;
    uint64_t NewSize;

    MCInst Original;
    std::optional<MCInst> Replacement;

    RewriteStatus Status;
    std::string Reason;
    uint64_t FileOffset = 0;
    bool HasRelocation = false;
    std::optional<uint64_t> BranchTarget;
};

// Mapping from an instruction's original address to its new address.
using AddressMap = std::unordered_map<uint64_t, uint64_t>;

struct StoreOpcodes {
    unsigned STRT;
    unsigned STRBT;
    unsigned STRHT;
};

static unsigned findOpcodeByName(const MCInstrInfo &MII, StringRef Name) {
    for (unsigned I = 0; I < MII.getNumOpcodes(); ++I) {
        if (MII.getName(I) == Name)
            return I;
    }

    return MII.getNumOpcodes();
}

/**
Handles store hardening depending on the specific instruction being passed in, considering
its opcode and operands.
*/
static void classifyStore(
    RewriteEntry &Entry,
    const MCInstrInfo &MII,
    const StoreOpcodes &Opcodes) {

    const MCInst &Inst = Entry.Original;
    StringRef OpcodeName = MII.getName(Inst.getOpcode());

    unsigned TargetOpcode = MII.getNumOpcodes();

    if (OpcodeName == "t2STRi12")
        TargetOpcode = Opcodes.STRT;
    else if (OpcodeName == "t2STRBi12")
        TargetOpcode = Opcodes.STRBT;
    else if (OpcodeName == "t2STRHi12")
        TargetOpcode = Opcodes.STRHT;

    if (TargetOpcode != MII.getNumOpcodes()) {
        if (Inst.getNumOperands() >= 3 &&
            Inst.getOperand(0).isReg() &&
            Inst.getOperand(1).isReg() &&
            Inst.getOperand(2).isImm()) {

            int64_t Imm = Inst.getOperand(2).getImm();

            if (Imm >= 0 && Imm <= 255) {
                MCInst Replacement = Inst;
                Replacement.setOpcode(TargetOpcode);

                Entry.Replacement = Replacement;
                Entry.Status = RewriteStatus::Direct;
            } else {
                Entry.Status = RewriteStatus::NeedsExpansion;
                Entry.Reason = "Immediate exceeds STRT range";
            }
        } else {
            Entry.Status = RewriteStatus::NeedsReview;
            Entry.Reason = "Unexpected operand layout";
        }
    }
    else if (OpcodeName == "tSTRi" ||
             OpcodeName == "tSTRBi" ||
             OpcodeName == "tSTRHi" ||
             OpcodeName == "tSTRspi") {

        Entry.Status = RewriteStatus::NeedsExpansion;
        Entry.Reason = "16-bit store needs 32-bit replacement";
    }
    else if (OpcodeName != "tHINT" && OpcodeName != "t2HINT") {
        Entry.Status = RewriteStatus::NeedsReview;
        Entry.Reason = "Store-like opcode not classified yet";
    }
}

// Find the operand holding the relative displacement, including BL and CBZ.
static int branchOperand(const MCInst &Inst, const MCInstrInfo &MII) {
    const MCInstrDesc &Desc = MII.get(Inst.getOpcode());
    for (unsigned I = 0; I < Desc.getNumOperands() && I < Inst.getNumOperands(); ++I)
        if (Desc.operands()[I].OperandType == MCOI::OPERAND_PCREL &&
            Inst.getOperand(I).isImm())
            return I;
    return -1;
}

static void classifyBranch(
    RewriteEntry &Entry,
    const MCInstrInfo &MII,
    const MCInstrAnalysis &Analysis) {

    StringRef OpcodeName = MII.getName(Entry.Original.getOpcode());
    if (OpcodeName != "tB" && OpcodeName != "tBcc" &&
        OpcodeName != "t2B" && OpcodeName != "t2Bcc" && OpcodeName != "tBL" &&
        OpcodeName != "tCBZ" && OpcodeName != "tCBNZ")
        return;

    uint64_t Target;
    if (!Analysis.evaluateBranch(Entry.Original, Entry.Address,
                                 Entry.OriginalSize, Target)) {
        Entry.Status = RewriteStatus::NeedsReview;
        Entry.Reason = "Could not resolve branch target";
        return;
    }

    Entry.BranchTarget = Target;
}

/**
If the instruction was successfully decoded, it passes it
along depending on the type of the instruction. Stores for
example will be relevant for store hardening and will be
looked at further in classifyStore().
*/
static RewriteEntry classifyInstruction(
    const MCInst &Inst,
    MCDisassembler::DecodeStatus DecodeStatus,
    uint64_t Address,
    uint64_t Size,
    const MCInstrInfo &MII,
    const StoreOpcodes &Opcodes,
    const MCInstrAnalysis &Analysis) {

    RewriteEntry Entry{
        Address,
        Size,
        Address,
        Size,
        Inst,
        std::nullopt,
        RewriteStatus::Unchanged,
        ""
    };

    if (DecodeStatus == MCDisassembler::SoftFail) {
        Entry.Status = RewriteStatus::NeedsReview;
        Entry.Reason = "Decoder reported SoftFail";
    } else {
        const MCInstrDesc &Desc = MII.get(Inst.getOpcode());
        if (Desc.mayStore())
            classifyStore(Entry, MII, Opcodes);
        if (Desc.isBranch() || Desc.isCall())
            classifyBranch(Entry, MII, Analysis);
    }

    return Entry;
}

/**
Responsible for printing all of the instructions in a detailed way
with the MCInstPrinter class, while adding extra information that
may be useful to the reader (like debugging).
*/
static void printInstruction(
    const RewriteEntry &Entry,
    const MCInstrInfo &MII,
    MCInstPrinter &Printer,
    const MCSubtargetInfo &STI) {

    const MCInstrDesc &Desc = MII.get(Entry.Original.getOpcode());

    outs() << format_hex(Entry.Address, 10)
           << "  "
           << MII.getName(Entry.Original.getOpcode())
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
    if (Entry.HasRelocation)
        outs() << "    [LINKER RELOCATION]";
    if (Entry.BranchTarget)
        outs() << "    [TARGET: " << format_hex(*Entry.BranchTarget, 10) << "]";

    if (Entry.Replacement) {
        outs() << "\n    -> ";
        Printer.printInst(&*Entry.Replacement, Entry.Address, "", STI, outs());
        outs() << " [DIRECT]";
    }
    else if (Entry.Status == RewriteStatus::NeedsExpansion ||
             Entry.Status == RewriteStatus::NeedsReview) {
        outs() << "\n    -> [PENDING: " << Entry.Reason << "]";
    }

    outs() << "\n";
}

/**
Uses the MCDisassembler class to primarily disassemble the .text
section, and passes along the MCInst and RewriteEntry vector to
classifyInstruction(), to then decide what kind of object should
be added.
*/
static std::vector<RewriteEntry> disassembleSections(
    const ObjectFile &Obj,
    MCDisassembler &Disassembler,
    const MCInstrInfo &MII,
    MCInstPrinter &Printer,
    const MCSubtargetInfo &STI,
    const StoreOpcodes &Opcodes,
    const MCInstrAnalysis &Analysis,
    const std::unordered_map<uint64_t, unsigned> &Relocs,
    ExitOnError &ExitOnErr) {

    std::vector<RewriteEntry> Rewrites;

    for (SectionRef Section : Obj.sections()) {
        if (!Section.isText() || Section.getSize() == 0)
            continue;

        StringRef Name = ExitOnErr(Section.getName());
        StringRef Contents = ExitOnErr(Section.getContents());

        outs() << "\n=== " << Name << " ===\n";

        ArrayRef<uint8_t> Bytes(
            reinterpret_cast<const uint8_t *>(Contents.data()),
            Contents.size());

        uint64_t BaseAddress = Section.getAddress();
        // Contents.data is the current section's bytes
        // Contents.data points to this section inside the original ELF.
        uint64_t SectionFileOffset = Contents.data() - Obj.getData().data();
        uint64_t Offset = 0;

        while (Offset < Bytes.size()) {
            MCInst Inst;
            uint64_t Size = 0;

            auto Status = Disassembler.getInstruction(
                Inst,
                Size,
                Bytes.drop_front(Offset),
                BaseAddress + Offset,
                nulls());

            if (Status != MCDisassembler::Success || Size == 0) {
                outs() << format_hex(BaseAddress + Offset, 10)
                       << "  <decode failed>\n";
                return {};
            }

            Rewrites.push_back(classifyInstruction(
                Inst, Status, BaseAddress + Offset, Size, MII, Opcodes, Analysis));
            Rewrites.back().FileOffset = SectionFileOffset + Offset;
            if (Relocs.count(BaseAddress + Offset)) {
                Rewrites.back().BranchTarget.reset();
                Rewrites.back().HasRelocation = true;
            }

            printInstruction(Rewrites.back(), MII, Printer, STI);
            Offset += Size;
        }
    }

    return Rewrites;
}

/**
Compute the new address of each instruction after planning all size changes.
Also map the end of .text so function sizes can be repaired later.
*/
static AddressMap calculateLayout(std::vector<RewriteEntry> &Rewrites) {
    AddressMap Map;
    uint64_t NewAddress = Rewrites.front().Address;
    uint64_t OldEnd = 0;

    for (RewriteEntry &Entry : Rewrites) {
        Entry.NewAddress = NewAddress;
        if (Entry.OriginalSize != 0) {
            Map[Entry.Address] = NewAddress;
            OldEnd = Entry.Address + Entry.OriginalSize;
        }
        NewAddress += Entry.NewSize;
    }
    Map[OldEnd] = NewAddress;
    return Map;
}

// Plan the wider instruction sizes before calculating any new addresses.
static void planWidenBranches(std::vector<RewriteEntry> &Rewrites,
                              const MCInstrInfo &MII) {
    for (RewriteEntry &Entry : Rewrites) {
        StringRef Name = MII.getName(Entry.Original.getOpcode());
        if (Entry.BranchTarget && (Name == "tB" || Name == "tBcc")) {
            Entry.NewSize = 4;
            Entry.Status = RewriteStatus::NeedsExpansion;
            Entry.Reason = "Branch widening planned";
        }
    }
}

/**
Construct wider B/Bcc instructions using their mapped targets. Already-wide
branches and compare-and-branch instructions also need their offsets repaired.
*/
static bool widenBranches(
    std::vector<RewriteEntry> &Rewrites,
    const AddressMap &Map,
    const MCInstrInfo &MII) {

    unsigned WideB = findOpcodeByName(MII, "t2B");
    unsigned WideBcc = findOpcodeByName(MII, "t2Bcc");
    for (RewriteEntry &Entry : Rewrites) {
        if (!Entry.BranchTarget)
            continue;

        auto It = Map.find(*Entry.BranchTarget);
        if (It == Map.end() || *Entry.BranchTarget ==
                Rewrites.back().Address + Rewrites.back().OriginalSize) {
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
            errs() << "Unsupported branch displacement at " << format_hex(Entry.Address, 10) << "\n";
            return false;
        }

        MCInst Replacement = Entry.Original;
        Replacement.setOpcode(TargetOpcode);
        Replacement.getOperand(Operand).setImm(Displacement);
        Entry.Replacement = Replacement;
        Entry.Status = RewriteStatus::Direct;
        Entry.Reason = "Branch target repaired";
    }
    return true;
}

// Encode one instruction, verify its target if needed, and append its bytes.
static bool emitInstruction(
    const MCInst &Inst,
    uint64_t Address,
    uint64_t ExpectedSize,
    std::optional<uint64_t> ExpectedTarget,
    MCCodeEmitter &Emitter,
    MCDisassembler &Disassembler,
    const MCInstrAnalysis &Analysis,
    MCInstPrinter &Printer,
    const MCSubtargetInfo &STI,
    std::vector<char> &CodeBytes) {

    SmallVector<char, 4> Encoded;
    SmallVector<MCFixup, 4> Fixups;
    Emitter.encodeInstruction(Inst, Encoded, Fixups, STI);

    if (!Fixups.empty() || Encoded.size() != ExpectedSize) {
        errs() << "Cannot encode instruction at "
               << format_hex(Address, 10) << "\n";
        return false;
    }

    if (ExpectedTarget) {
        ArrayRef<uint8_t> Bytes(
            reinterpret_cast<const uint8_t *>(Encoded.data()), Encoded.size());
        MCInst Decoded;
        uint64_t DecodedSize = 0;
        uint64_t DecodedTarget = 0;
        auto Status = Disassembler.getInstruction(
            Decoded, DecodedSize, Bytes, Address, nulls());

        if (Status != MCDisassembler::Success ||
            DecodedSize != ExpectedSize ||
            Decoded.getOpcode() != Inst.getOpcode() ||
            !Analysis.evaluateBranch(Decoded, Address, DecodedSize,
                                     DecodedTarget) ||
            DecodedTarget != *ExpectedTarget ||
            Decoded.getNumOperands() != Inst.getNumOperands()) {
            errs() << "Encoded branch target mismatch at "
                   << format_hex(Address, 10) << "\n";
            return false;
        }
        // Preserve the condition code and other register/immediate operands too.
        for (unsigned I = 0; I < Inst.getNumOperands(); ++I) {
            const MCOperand &A = Inst.getOperand(I);
            const MCOperand &B = Decoded.getOperand(I);
            if ((A.isImm() && (!B.isImm() || A.getImm() != B.getImm())) ||
                (A.isReg() && (!B.isReg() || A.getReg() != B.getReg()))) {
                errs() << "Encoded branch operand mismatch\n";
                return false;
            }
        }
    }

    outs() << format_hex(Address, 10) << "  ";
    Printer.printInst(&Inst, Address, "", STI, outs());
    outs() << "    [";
    for (char Byte : Encoded)
        outs() << " " << format_hex_no_prefix(
            static_cast<uint8_t>(Byte), 2);
    outs() << " ]\n";

    CodeBytes.insert(CodeBytes.end(), Encoded.begin(), Encoded.end());
    return true;
}

// Encode the planned instruction stream in memory.
static bool encodeInMemory(
    const std::vector<RewriteEntry> &Rewrites,
    const AddressMap &Map,
    StringRef OriginalBytes,
    MCCodeEmitter &Emitter,
    MCDisassembler &Disassembler,
    const MCInstrAnalysis &Analysis,
    MCInstPrinter &Printer,
    const MCSubtargetInfo &STI,
    std::vector<char> &CodeBytes) {

    CodeBytes.clear();

    for (const RewriteEntry &Entry : Rewrites) {
        // Keep unchanged instructions byte-for-byte, including relocation addends.
        // Store replacements are intentionally not applied in this pass.
        if (!Entry.BranchTarget && Entry.OriginalSize != 0) {
            if (Entry.NewSize != Entry.OriginalSize ||
                Entry.FileOffset + Entry.OriginalSize > OriginalBytes.size())
                return false;
            StringRef Raw = OriginalBytes.substr(Entry.FileOffset, Entry.OriginalSize);
            CodeBytes.insert(CodeBytes.end(), Raw.begin(), Raw.end());
            continue;
        }
        if (Entry.BranchTarget && !Entry.Replacement)
            return false;
        const MCInst &Inst = Entry.BranchTarget ? *Entry.Replacement : Entry.Original;

        std::optional<uint64_t> ExpectedTarget;
        if (Entry.BranchTarget) {
            auto It = Map.find(*Entry.BranchTarget);
            if (It == Map.end())
                return false;
            ExpectedTarget = It->second;
        }

        if (!emitInstruction(Inst, Entry.NewAddress, Entry.NewSize,
                             ExpectedTarget, Emitter, Disassembler, Analysis,
                             Printer, STI, CodeBytes))
            return false;
    }

    outs() << "Total encoded .text bytes: " << CodeBytes.size() << "\n";
    return true;
}

// Show where each branch and its original target will move.
static void printBranchMappings(
    const std::vector<RewriteEntry> &Rewrites,
    const AddressMap &Map) {

    for (const RewriteEntry &Entry : Rewrites) {
        if (!Entry.BranchTarget)
            continue;

        auto It = Map.find(*Entry.BranchTarget);
        if (It == Map.end()) {
            outs() << "Branch target not mapped: "
                   << format_hex(*Entry.BranchTarget, 10) << "\n";
            continue;
        }

        outs() << "Branch: "
               << format_hex(Entry.Address, 10)
               << " -> " << format_hex(Entry.NewAddress, 10)
               << "\nTarget: "
               << format_hex(*Entry.BranchTarget, 10)
               << " -> " << format_hex(It->second, 10)
               << "\n";
    }
}

// File layout information before changing any bytes in the ELF.
struct ElfSection {
    uint32_t Type, Flags, Offset, Size, Link, Info, Align, EntSize;
};

struct ElfLayout {
    uint32_t ShOff;
    uint16_t ShEntSize, ShNum;
    unsigned TextIndex;
    uint64_t Alignment = 4;
    std::vector<ElfSection> Sections;
};

static bool fail(StringRef Message) {
    errs() << Message << "\n";
    return false;
}

/**
Read the original section headers before changing the file. For now, the
rewriter accepts one executable .text section in an ARM ELF32 object.
*/
static bool readElfLayout(const ObjectFile &Obj, ElfLayout &Layout,
                          ExitOnError &ExitOnErr) {
    StringRef Bytes = Obj.getData();
    if (Bytes.size() < 52 || Bytes.substr(0, 4) != "\x7f" "ELF" ||
        static_cast<uint8_t>(Bytes[4]) != ELF::ELFCLASS32 ||
        static_cast<uint8_t>(Bytes[5]) != ELF::ELFDATA2LSB ||
        support::endian::read16le(Bytes.data() + 16) != ELF::ET_REL ||
        support::endian::read16le(Bytes.data() + 18) != ELF::EM_ARM ||
        support::endian::read16le(Bytes.data() + 44) != 0)
        return fail("Expected a little-endian ARM ELF32 relocatable object");

    Layout.ShOff = support::endian::read32le(Bytes.data() + 32);
    Layout.ShEntSize = support::endian::read16le(Bytes.data() + 46);
    Layout.ShNum = support::endian::read16le(Bytes.data() + 48);
    Layout.TextIndex = Layout.ShNum;

    if (Layout.ShEntSize != 40 || Layout.ShNum == 0 ||
        uint64_t(Layout.ShOff) + uint64_t(Layout.ShNum) * 40 > Bytes.size())
        return fail("Unsupported section header table");

    for (SectionRef Section : Obj.sections()) {
        StringRef Name = ExitOnErr(Section.getName());
        if (Section.getSize() && (Name.starts_with(".debug") || Name.starts_with(".zdebug") || Name == ".eh_frame" ||
                                  Name.starts_with(".gcc_except_table") || Name.starts_with(".ARM.extab")))
            return fail("Debug/unwind address ranges are not supported yet");
        if (!Section.isText() || Section.getSize() == 0)
            continue;
        if (Name != ".text" ||
            Layout.TextIndex != Layout.ShNum || Section.getAddress() != 0)
            return fail("Expected a single nonempty executable .text section");
        Layout.TextIndex = Section.getIndex();
    }
    if (Layout.TextIndex >= Layout.ShNum)
        return fail("Missing .text section");

    for (unsigned I = 0; I < Layout.ShNum; ++I) {
        const char *H = Bytes.data() + Layout.ShOff + I * 40;
        ElfSection S{
            support::endian::read32le(H + 4),
            support::endian::read32le(H + 8),
            support::endian::read32le(H + 16),
            support::endian::read32le(H + 20),
            support::endian::read32le(H + 24),
            support::endian::read32le(H + 28),
            support::endian::read32le(H + 32),
            support::endian::read32le(H + 36)
        };
        if (S.Type != ELF::SHT_NOBITS &&
            uint64_t(S.Offset) + S.Size > Bytes.size())
            return fail("Section extends past end of file");
        if (S.Align && (S.Align & (S.Align - 1)))
            return fail("Invalid section alignment");
        Layout.Sections.push_back(S);
    }

    const ElfSection &Text = Layout.Sections[Layout.TextIndex];
    uint64_t TextEnd = uint64_t(Text.Offset) + Text.Size;
    if (Text.Type != ELF::SHT_PROGBITS || Text.Offset < 52 ||
        TextEnd > Layout.ShOff)
        return fail("Unsupported .text layout");

    for (unsigned I = 1; I < Layout.ShNum; ++I) {
        const ElfSection &S = Layout.Sections[I];
        if (I != Layout.TextIndex && S.Type != ELF::SHT_NOBITS && S.Size &&
            S.Offset < TextEnd && uint64_t(S.Offset) + S.Size > Text.Offset)
            return fail("Overlapping .text section");
        // All later sections will move by the same alignment multiple.
        if (S.Offset >= TextEnd)
            Layout.Alignment = std::max(Layout.Alignment, uint64_t(S.Align));
    }
    // Mapping symbols mark embedded data or ARM instructions that a linear
    // Thumb disassembly cannot safely treat as code.
    for (const ElfSection &S : Layout.Sections) {
        if (S.Type != ELF::SHT_SYMTAB)
            continue;
        if (S.EntSize != 16 || S.Size % 16 || S.Link >= Layout.ShNum)
            return fail("Invalid symbol table");
        const ElfSection &Strings = Layout.Sections[S.Link];
        if (Strings.Type != ELF::SHT_STRTAB)
            return fail("Invalid symbol string table");
        for (uint64_t I = 0; I < S.Size; I += 16) {
            const char *Sym = Bytes.data() + S.Offset + I;
            if (support::endian::read16le(Sym + 14) != Layout.TextIndex)
                continue;
            uint32_t NameOff = support::endian::read32le(Sym);
            if (NameOff >= Strings.Size)
                return fail("Invalid symbol name offset");
            StringRef Name = Bytes.substr(Strings.Offset + NameOff, Strings.Size - NameOff);
            Name = Name.split('\0').first;
            if (Name == "$d" || Name.starts_with("$d.") ||
                Name == "$a" || Name.starts_with("$a."))
                return fail("Embedded data or ARM-state code in .text is unsupported");
        }
    }
    return true;
}

// Locate relocations whose place is inside .text. Their target is determined
// by the linker, not by evaluating the instruction's placeholder immediate.
static bool collectTextRelocations(StringRef Bytes, const ElfLayout &Layout,
                                   std::unordered_map<uint64_t, unsigned> &Relocs) {
    const auto &Text = Layout.Sections[Layout.TextIndex];
    for (const ElfSection &S : Layout.Sections) {
        if (S.Type != ELF::SHT_REL && S.Type != ELF::SHT_RELA)
            continue;
        if (S.Type != ELF::SHT_REL || S.EntSize != 8 || S.Size % 8 ||
            S.Info >= Layout.ShNum || S.Link >= Layout.ShNum)
            return fail("Unsupported relocation section");
        if (S.Info != Layout.TextIndex)
            continue;
        for (uint64_t I = 0; I < S.Size; I += 8) {
            const char *R = Bytes.data() + S.Offset + I;
            uint32_t Offset = support::endian::read32le(R);
            unsigned Type = support::endian::read32le(R + 4) & 0xff;
            if (Offset >= Text.Size || !Relocs.emplace(Offset, Type).second)
                return fail("Invalid or multiple relocations at a .text address");
        }
    }
    return true;
}

/**
For now, refuse known PC-dependent forms that this branch pass cannot repair.
Relocated BL/B.W instructions keep their original addend for the linker.
*/
static bool validateInstructions(std::vector<RewriteEntry> &Rewrites,
                                 const ElfLayout &Layout,
                                 const std::unordered_map<uint64_t, unsigned> &Relocs,
                                 const MCInstrInfo &MII,
                                 const MCRegisterInfo &MRI,
                                 const MCInstrAnalysis &Analysis,
                                 const MCSubtargetInfo &STI) {
    uint64_t End = 0;
    unsigned SeenRelocs = 0;
    for (RewriteEntry &Entry : Rewrites) {
        if (Entry.Address != End)
            return fail("Non-contiguous instruction stream");
        End += Entry.OriginalSize;
        const MCInst &Inst = Entry.Original;
        StringRef Name = MII.getName(Inst.getOpcode());
        auto It = Relocs.find(Entry.Address);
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
                return fail("Unsupported instruction relocation (including narrow relocated branches)");
            continue;
        }
        if (Name == "t2IT" || Name == "t2TBB" || Name == "t2TBH")
            return fail("IT blocks and table branches are not supported yet");
        if (Entry.BranchTarget)
            continue;
        if (Entry.Reason == "Could not resolve branch target" ||
            branchOperand(Inst, MII) >= 0 || Name.contains("ADR") ||
            Name.contains("pci") || Analysis.evaluateMemoryOperandAddress(
                Inst, &STI, Entry.Address, Entry.OriginalSize)) {
            errs() << "Unsupported PC-relative reference: " << Name
                   << " at " << format_hex(Entry.Address, 10) << "\n";
            return false;
        }
        for (const MCOperand &Op : Inst)
            if (Op.isReg() && Op.getReg() && StringRef(MRI.getName(Op.getReg())) == "PC" &&
                Name != "tPOP" && Name != "t2LDMIA_RET")
                return fail("Unsupported explicit PC operand");
    }
    if (End != Layout.Sections[Layout.TextIndex].Size || SeenRelocs != Relocs.size())
        return fail("Incomplete .text decoding or relocation coverage");
    return true;
}

/**
Update relocation places and supported addends before moving the sections.
REL relocations store their addend in the original instruction or data bytes.
*/
static bool fixRelocations(std::string &Bytes, const ElfLayout &Layout,
                           const AddressMap &Map) {
    for (const ElfSection &S : Layout.Sections) {
        if (S.Type != ELF::SHT_REL)
            continue;
        const ElfSection &Target = Layout.Sections[S.Info];
        const ElfSection &Symtab = Layout.Sections[S.Link];
        if (Symtab.Type != ELF::SHT_SYMTAB || Symtab.EntSize != 16 ||
            Symtab.Size % 16)
            return fail("Invalid relocation symbol table");

        for (uint64_t I = 0; I < S.Size; I += 8) {
            char *R = Bytes.data() + S.Offset + I;
            uint32_t Offset = support::endian::read32le(R);
            uint32_t Info = support::endian::read32le(R + 4);
            unsigned Type = Info & 0xff;
            unsigned SymbolIndex = Info >> 8;
            if (uint64_t(SymbolIndex) * 16 + 16 > Symtab.Size)
                return fail("Invalid relocation symbol index");

            const char *Sym = Bytes.data() + Symtab.Offset + SymbolIndex * 16;
            uint16_t SectionIndex = support::endian::read16le(Sym + 14);
            unsigned SymType = static_cast<uint8_t>(Sym[12]) & 0xf;
            uint32_t Value = support::endian::read32le(Sym + 4);
            bool PlaceInText = S.Info == Layout.TextIndex;
            bool SymbolInText = SectionIndex == Layout.TextIndex;

            if (PlaceInText) {
                auto NewPlace = Map.find(Offset);
                if (NewPlace == Map.end())
                    return fail("Relocation place is not a mapped instruction");
                // Only unchanged 32-bit instructions can retain their relocation.
                // The branch pass checks which instruction/relocation pairs are allowed.
                support::endian::write32le(R, NewPlace->second);
                if (SymbolInText && (SymType == ELF::STT_SECTION ||
                    Type == ELF::R_ARM_THM_MOVW_ABS_NC || Type == ELF::R_ARM_THM_MOVT_ABS))
                    return fail("Instruction relocation with a code-address addend is not supported");
                continue;
            }

            if (!SymbolInText || Type == ELF::R_ARM_NONE)
                continue;

            // Data references to code, including .ARM.exidx PREL31 entries.
            // If the addend points inside .text, map the target as well as the symbol.
            if (Type != ELF::R_ARM_ABS32 && Type != ELF::R_ARM_REL32 &&
                Type != ELF::R_ARM_PREL31)
                return fail("Unsupported relocation referencing .text");
            if (Target.Type == ELF::SHT_NOBITS || uint64_t(Offset) + 4 > Target.Size)
                return fail("Invalid data relocation place");
            char *Place = Bytes.data() + Target.Offset + Offset;
            uint32_t Raw = support::endian::read32le(Place);
            bool Prel31 = Type == ELF::R_ARM_PREL31;
            int64_t Addend = Prel31
                ? int64_t(Raw & 0x3fffffff) - ((Raw & 0x40000000) ? (1LL << 30) : 0)
                : int64_t(Raw) - ((Raw & 0x80000000) ? (1LL << 32) : 0);

            uint64_t OldBase = SymType == ELF::STT_FUNC ? Value & ~1u : Value;
            int64_t OldTarget = int64_t(OldBase) + Addend;
            if (OldTarget < 0)
                return fail("Unsupported negative code-reference target");
            auto NewBase = Map.find(OldBase);
            auto NewTarget = Map.find(uint64_t(OldTarget) & ~1ULL);
            if (NewBase == Map.end() || NewTarget == Map.end())
                return fail("Code-reference addend does not point to a mapped address");
            uint64_t Base = SymType == ELF::STT_SECTION ? OldBase : NewBase->second;
            int64_t NewAddend = int64_t(NewTarget->second) + (OldTarget & 1) - int64_t(Base);
            if (Prel31 && (NewAddend < -(1LL << 30) || NewAddend >= (1LL << 30)))
                return fail("PREL31 addend out of range");
            if (!Prel31 && (NewAddend < INT32_MIN || NewAddend > INT32_MAX))
                return fail("Data relocation addend out of range");
            uint32_t NewRaw = static_cast<uint32_t>(NewAddend);
            if (Prel31)
                NewRaw = (Raw & 0x80000000u) | (NewRaw & 0x7fffffffu);
            support::endian::write32le(Place, NewRaw);
        }
    }
    return true;
}

/**
Fix the section-relative value and size of symbols in .text. ARM function
symbols can have bit zero set to identify Thumb code, which must be preserved.
*/
static bool fixSymbols(std::string &Bytes, const ElfLayout &Layout,
                       const AddressMap &Map) {
    for (const ElfSection &S : Layout.Sections) {
        if (S.Type != ELF::SHT_SYMTAB)
            continue;
        if (S.EntSize != 16 || S.Size % 16 || S.Link >= Layout.ShNum)
            return fail("Invalid ELF32 symbol table");
        for (uint64_t I = 0; I < S.Size; I += 16) {
            char *Sym = Bytes.data() + S.Offset + I;
            if (support::endian::read16le(Sym + 14) != Layout.TextIndex)
                continue;
            unsigned Type = static_cast<uint8_t>(Sym[12]) & 0xf;
            if (Type == ELF::STT_SECTION)
                continue;

            uint32_t Value = support::endian::read32le(Sym + 4);
            uint32_t Size = support::endian::read32le(Sym + 8);
            uint32_t Thumb = Type == ELF::STT_FUNC ? Value & 1u : 0;
            uint64_t Start = Value - Thumb;
            auto NewStart = Map.find(Start);
            auto NewEnd = Map.find(Start + Size);
            if (NewStart == Map.end() || (Size && NewEnd == Map.end()))
                return fail("Symbol boundary is not a mapped instruction boundary");
            support::endian::write32le(Sym + 4, NewStart->second | Thumb);
            if (Size)
                support::endian::write32le(Sym + 8, NewEnd->second - NewStart->second);
        }
    }
    return true;
}

/**
Fix physical ELF file offsets after replacing .text. Unlike st_value and
r_offset, these offsets are measured from the beginning of the file.
*/
static bool fixSectionHeaders(std::string &Bytes, const ElfLayout &Layout,
                               uint64_t Added, uint64_t NewTextSize) {
    const ElfSection &Text = Layout.Sections[Layout.TextIndex];
    uint64_t OldTextEnd = uint64_t(Text.Offset) + Text.Size;
    uint64_t NewShOff = uint64_t(Layout.ShOff) + Added;
    if (NewShOff > UINT32_MAX || NewTextSize > UINT32_MAX)
        return fail("ELF32 layout out of range");
    support::endian::write32le(Bytes.data() + 32, NewShOff);

    for (unsigned I = 1; I < Layout.ShNum; ++I) {
        uint64_t Header = NewShOff + I * Layout.ShEntSize;
        uint64_t Offset = Layout.Sections[I].Offset;
        if (Offset >= OldTextEnd && I != Layout.TextIndex) {
            if (Offset + Added > UINT32_MAX)
                return fail("Section offset out of range");
            support::endian::write32le(Bytes.data() + Header + 16, Offset + Added);
        }
        if (I == Layout.TextIndex)
            support::endian::write32le(Bytes.data() + Header + 20, NewTextSize);
    }
    return true;
}

/**
Replace .text with the encoded instruction stream, and repair ELF metadata.
This function does not care which instruction transformations were performed.
*/
static bool writeElf(StringRef OutputPath, const ObjectFile &Obj,
                     ArrayRef<char> CodeBytes, const ElfLayout &Layout,
                     const AddressMap &Map) {
    std::string Bytes = Obj.getData().str();
    const ElfSection &Text = Layout.Sections[Layout.TextIndex];
    if (CodeBytes.size() < Text.Size || CodeBytes.size() > UINT32_MAX)
        return fail("Only same-size or growing .text is supported for now");

    auto End = Map.find(Text.Size);
    if (End == Map.end() || End->second != CodeBytes.size())
        return fail("Encoded .text size does not match the planned layout");

    // Repair section-relative references while the original file offsets are valid.
    // Relocations must come first because their addends use the old symbol values.
    if (!fixRelocations(Bytes, Layout, Map) || !fixSymbols(Bytes, Layout, Map))
        return false;

    uint64_t Growth = CodeBytes.size() - Text.Size;
    uint64_t Added = ((Growth + Layout.Alignment - 1) / Layout.Alignment) * Layout.Alignment;
    if (uint64_t(Layout.ShOff) + Added > UINT32_MAX)
        return fail("ELF32 layout out of range");

    // Replace all the code, then pad outside .text to preserve later alignment.
    Bytes.replace(Text.Offset, Text.Size, CodeBytes.data(), CodeBytes.size());
    Bytes.insert(uint64_t(Text.Offset) + CodeBytes.size(), Added - Growth, '\0');
    if (!fixSectionHeaders(Bytes, Layout, Added, CodeBytes.size()))
        return false;

    std::error_code EC;
    raw_fd_ostream Output(OutputPath, EC);
    if (EC) {
        errs() << EC.message() << "\n";
        return false;
    }
    Output << Bytes;
    Output.close();
    if (Output.has_error())
        return false;
    outs() << "Wrote ELF: " << OutputPath << " (.text: " << Text.Size
           << " -> " << CodeBytes.size() << " bytes)\n";
    return true;
}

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
    std::unique_ptr<MCSubtargetInfo> STI(
        TheTarget->createMCSubtargetInfo(TT, CPU, Features));
    if (!MRI || !MII || !STI) {
        errs() << "Failed to initialize LLVM MC target information\n";
        return 1;
    }
    std::unique_ptr<MCAsmInfo> MAI(
        TheTarget->createMCAsmInfo(*MRI, TT, Options));

    if (!MAI) {
        errs() << "Failed to initialize LLVM MC target information\n";
        return 1;
    }

    StoreOpcodes Opcodes{
        findOpcodeByName(*MII, "t2STRT"),
        findOpcodeByName(*MII, "t2STRBT"),
        findOpcodeByName(*MII, "t2STRHT")
    };

    if (Opcodes.STRT == MII->getNumOpcodes() ||
        Opcodes.STRBT == MII->getNumOpcodes() ||
        Opcodes.STRHT == MII->getNumOpcodes()) {
        errs() << "Could not find all ARM unprivileged store opcodes\n";
        return 1;
    }

    MCContext Ctx(TT, MAI.get(), MRI.get(), STI.get());

    std::unique_ptr<MCDisassembler> Disassembler(
        TheTarget->createMCDisassembler(*STI, Ctx));

    std::unique_ptr<MCInstPrinter> Printer(
        TheTarget->createMCInstPrinter(
            TT, MAI->getAssemblerDialect(), *MAI, *MII, *MRI));

    std::unique_ptr<MCCodeEmitter> Emitter(
        TheTarget->createMCCodeEmitter(*MII, Ctx));

    if (!Disassembler || !Printer || !Emitter) {
        errs() << "Failed to create ARM disassembler/printer\n";
        return 1;
    }

    std::unique_ptr<MCInstrAnalysis> Analysis(
        TheTarget->createMCInstrAnalysis(MII.get()));

    if (!Analysis)
        return 1;

    ElfLayout Layout;
    if (!readElfLayout(*Obj, Layout, ExitOnErr))
        return 1;
    std::unordered_map<uint64_t, unsigned> Relocs;
    if (!collectTextRelocations(Obj->getData(), Layout, Relocs))
        return 1;

    std::vector<RewriteEntry> Rewrites = disassembleSections(
        *Obj, *Disassembler, *MII, *Printer, *STI, Opcodes, *Analysis, Relocs, ExitOnErr);

    if (Rewrites.empty() || !validateInstructions(Rewrites, Layout, Relocs,
                                                 *MII, *MRI, *Analysis, *STI))
        return 1;

    planWidenBranches(Rewrites, *MII);
    AddressMap Map = calculateLayout(Rewrites);
    if (!widenBranches(Rewrites, Map, *MII))
        return 1;
    printBranchMappings(Rewrites, Map);

    std::vector<char> CodeBytes;
    if (!encodeInMemory(Rewrites, Map, Obj->getData(), *Emitter, *Disassembler,
                        *Analysis, *Printer, *STI, CodeBytes))
        return 1;

    return writeElf(argv[2], *Obj, CodeBytes, Layout, Map) ? 0 : 1;
}
