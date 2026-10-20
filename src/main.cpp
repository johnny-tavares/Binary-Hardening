#include <cstdint>
#include <memory>
#include <string>

#include "llvm/ADT/ArrayRef.h"
#include "llvm/MC/MCAsmInfo.h"
#include "llvm/MC/MCContext.h"
#include "llvm/MC/MCDisassembler/MCDisassembler.h"
#include "llvm/MC/MCInst.h"
#include "llvm/MC/MCInstPrinter.h"
#include "llvm/MC/MCInstrDesc.h"
#include "llvm/MC/MCInstrInfo.h"
#include "llvm/MC/MCRegisterInfo.h"
#include "llvm/MC/MCSubtargetInfo.h"
#include "llvm/MC/MCTargetOptions.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Object/Binary.h"
#include "llvm/Object/ObjectFile.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Triple.h"

using namespace llvm;
using namespace llvm::object;

static unsigned findOpcodeByName(const MCInstrInfo &MII, StringRef Name) {
    for (unsigned I = 0; I < MII.getNumOpcodes(); ++I) {
        if (MII.getName(I) == Name)
            return I;
    }

    return MII.getNumOpcodes();
}

int main(int argc, char **argv) {
    if (argc != 2) {
        errs() << "Usage: " << argv[0] << " <ARM ELF/object>\n";
        return 1;
    }

    // Make LLVM's targets/disassemblers available.
    LLVMInitializeARMTargetInfo();
    LLVMInitializeARMTargetMC();
    LLVMInitializeARMDisassembler();

    ExitOnError ExitOnErr;
    ExitOnErr.setBanner("binary-silhouette: ");

    // ------------------------------------------------------------
    // 1. Open ELF/object file.
    // ------------------------------------------------------------
    auto Binary = ExitOnErr(createBinary(argv[1]));

    auto *Obj = dyn_cast<ObjectFile>(Binary.getBinary());
    if (!Obj) {
        errs() << "Input is not an object/ELF file\n";
        return 1;
    }

    // ------------------------------------------------------------
    // 2. Set up the ARM target.
    //
    // Silhouette's STM32F469 uses Cortex-M4, use:
    //      thumbv7em-none-eabi / cortex-m4
    // ------------------------------------------------------------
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

    // What ARM registers are
    std::unique_ptr<MCRegisterInfo> MRI(
        TheTarget->createMCRegInfo(TT));

    // What ARM instructions are
    std::unique_ptr<MCInstrInfo> MII(
        TheTarget->createMCInstrInfo());

    // Which subset/features apply to Cortex-M4
    std::unique_ptr<MCSubtargetInfo> STI(
        TheTarget->createMCSubtargetInfo(TT, CPU, Features));

    // Assembly conventions
    std::unique_ptr<MCAsmInfo> MAI(
        TheTarget->createMCAsmInfo(*MRI, TT, Options));

    if (!MRI || !MII || !STI || !MAI) {
        errs() << "Failed to initialize LLVM MC target information\n";
        return 1;
    }

    unsigned STRTOpcode = findOpcodeByName(*MII, "t2STRT");

    if (STRTOpcode == MII->getNumOpcodes()) {
        errs() << "Could not find ARM t2STRT opcode\n";
        return 1;
    }

    MCContext Ctx(
        TT,
        MAI.get(),
        MRI.get(),
        STI.get()
    );

    std::unique_ptr<MCDisassembler> Disassembler(
        TheTarget->createMCDisassembler(*STI, Ctx));

    std::unique_ptr<MCInstPrinter> Printer(
        TheTarget->createMCInstPrinter(
            TT,
            MAI->getAssemblerDialect(),
            *MAI,
            *MII,
            *MRI));

    if (!Disassembler || !Printer) {
        errs() << "Failed to create ARM disassembler/printer\n";
        return 1;
    }

    // ------------------------------------------------------------
    // 3. Find executable sections and disassemble them.
    // ------------------------------------------------------------
    for (SectionRef Section : Obj->sections()) {
        if (!Section.isText())
            continue;

        StringRef Name = ExitOnErr(Section.getName());
        StringRef Contents = ExitOnErr(Section.getContents());

        outs() << "\n=== " << Name << " ===\n";

        ArrayRef<uint8_t> Bytes(
            reinterpret_cast<const uint8_t *>(Contents.data()),
            Contents.size());

        uint64_t BaseAddress = Section.getAddress();
        uint64_t Offset = 0;

        while (Offset < Bytes.size()) {
            MCInst Inst;
            uint64_t Size = 0;

            auto Status =
                Disassembler->getInstruction(
                    Inst,
                    Size,
                    Bytes.drop_front(Offset),
                    BaseAddress + Offset,
                    nulls());

            if (Status == MCDisassembler::Fail || Size == 0) {
                outs() << format_hex(BaseAddress + Offset, 10)
                       << "  <decode failed>\n";

                // Cortex-M instructions are at least 2 bytes.
                Offset += 2;
                continue;
            }

            const MCInstrDesc &Desc =
                MII->get(Inst.getOpcode());

            MCInst Replacement;
            bool HasDirectReplacement = false;

            StringRef OpcodeName = MII->getName(Inst.getOpcode());

            if (OpcodeName == "t2STRi12" &&
                Inst.getNumOperands() >= 3 &&
                Inst.getOperand(0).isReg() &&
                Inst.getOperand(1).isReg() &&
                Inst.getOperand(2).isImm()) {

                int64_t Imm = Inst.getOperand(2).getImm();

                // STRT only has an unsigned 8-bit immediate offset.
                if (Imm >= 0 && Imm <= 255) {
                    Replacement = Inst;
                    Replacement.setOpcode(STRTOpcode);

                    HasDirectReplacement = true;
                }
            }

            outs() << format_hex(BaseAddress + Offset, 10)
                   << "  "
                   << MII->getName(Inst.getOpcode())
                   << "  ";

            Printer->printInst(
                &Inst,
                BaseAddress + Offset,
                "",
                *STI,
                outs());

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

            if (HasDirectReplacement) {
                outs() << "\n"
                    << "            -> ";

                Printer->printInst(
                    &Replacement,
                    BaseAddress + Offset,
                    "",
                    *STI,
                    outs());

                outs() << "    [DIRECT STR -> STRT]";
            }

            outs() << "\n";

            Offset += Size;
        }
    }

    return 0;
}