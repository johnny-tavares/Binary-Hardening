#include "ElfRewrite.h"

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <string>
#include <system_error>
#include <utility>

#include "llvm/BinaryFormat/ELF.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/raw_ostream.h"

using namespace llvm;
using namespace llvm::object;

/**
 * Print an error message and return false so validation and ELF repair
 * functions can stop immediately when they encounter an unsupported case.
 */
bool fail(StringRef Message) {
    errs() << Message << "\n";
    return false;
}

/**
 * Read and validate the original ELF32 header and section headers before
 * changing any bytes. For now, accept only little-endian ARM relocatable
 * objects (ET_REL) with one nonempty executable .text section and no program
 * headers. Record file offsets, section indices and alignment requirements.
 */
bool readElfLayout(const ObjectFile &Obj, ElfLayout &Layout, ExitOnError &ExitOnErr) {
    StringRef Bytes = Obj.getData();
    if (Bytes.size() < 52 ||
        Bytes.substr(0, 4) != "\x7f"
                              "ELF" ||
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
        if (Section.getSize() &&
            (Name.starts_with(".debug") || Name.starts_with(".zdebug") || Name == ".eh_frame" ||
             Name.starts_with(".gcc_except_table") || Name.starts_with(".ARM.extab")))
            return fail("Debug/unwind address ranges are not supported yet");
        if (!Section.isText() || Section.getSize() == 0)
            continue;
        if (Name != ".text" || Layout.TextIndex != Layout.ShNum || Section.getAddress() != 0)
            return fail("Expected a single nonempty executable .text section");
        Layout.TextIndex = Section.getIndex();
    }
    if (Layout.TextIndex >= Layout.ShNum)
        return fail("Missing .text section");

    for (unsigned I = 0; I < Layout.ShNum; ++I) {
        const char *H = Bytes.data() + Layout.ShOff + I * 40;
        ElfSection S{support::endian::read32le(H + 4),  support::endian::read32le(H + 8),
                     support::endian::read32le(H + 16), support::endian::read32le(H + 20),
                     support::endian::read32le(H + 24), support::endian::read32le(H + 28),
                     support::endian::read32le(H + 32), support::endian::read32le(H + 36)};
        if (S.Type != ELF::SHT_NOBITS && uint64_t(S.Offset) + S.Size > Bytes.size())
            return fail("Section extends past end of file");
        if (S.Align && (S.Align & (S.Align - 1)))
            return fail("Invalid section alignment");
        Layout.Sections.push_back(S);
    }

    const ElfSection &Text = Layout.Sections[Layout.TextIndex];
    uint64_t TextEnd = uint64_t(Text.Offset) + Text.Size;
    if (Text.Type != ELF::SHT_PROGBITS || Text.Offset < 52 || TextEnd > Layout.ShOff)
        return fail("Unsupported .text layout");

    for (unsigned I = 1; I < Layout.ShNum; ++I) {
        const ElfSection &S = Layout.Sections[I];
        if (I != Layout.TextIndex && S.Type != ELF::SHT_NOBITS && S.Size && S.Offset < TextEnd &&
            uint64_t(S.Offset) + S.Size > Text.Offset)
            return fail("Overlapping .text section");
        // All later sections will move by the same alignment multiple.
        if (S.Offset >= TextEnd)
            Layout.Alignment = std::max(Layout.Alignment, uint64_t(S.Align));
    }
    return true;
}

/**
 * Read ARM mapping symbols from .symtab, resolving their names through the
 * linked string table (sh_link). The $t/$d symbols identify the start of
 * Thumb code and data intervals. Sort them by section-relative address and
 * reject conflicting or missing initial mappings.
 */
bool collectMappingSymbols(StringRef Bytes, ElfLayout &Layout) {
    const auto &Text = Layout.Sections[Layout.TextIndex];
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
            if (Name == "$a" || Name.starts_with("$a."))
                return fail("ARM-state code is unsupported on Cortex-M4");
            bool Data = Name == "$d" || Name.starts_with("$d.");
            bool Thumb = Name == "$t" || Name.starts_with("$t.");
            if (!Data && !Thumb)
                continue;
            uint32_t Address = support::endian::read32le(Sym + 4);
            if (Address >= Text.Size || (Thumb && Address % 2))
                return fail("Invalid mapping symbol address");
            Layout.Mappings.push_back({Address, Data ? EntryKind::Data : EntryKind::Instruction});
        }
    }

    // Symbol table order is not necessarily address order.
    std::sort(Layout.Mappings.begin(), Layout.Mappings.end(),
              [](const MappingSymbol &A, const MappingSymbol &B) { return A.Address < B.Address; });
    std::vector<MappingSymbol> Unique;
    for (const MappingSymbol &Mapping : Layout.Mappings) {
        if (!Unique.empty() && Unique.back().Address == Mapping.Address) {
            if (Unique.back().Kind != Mapping.Kind)
                return fail("Conflicting mapping symbols");
            continue;
        }
        Unique.push_back(Mapping);
    }
    Layout.Mappings = std::move(Unique);
    if (Layout.Mappings.empty() || Layout.Mappings.front().Address != 0)
        return fail("Missing initial .text mapping symbol");
    return true;
}

/**
 * Determine whether a section-relative .text offset belongs to a data interval.
 * Find the last mapping symbol at or before the offset; it defines the kind
 * of bytes at that location until the next mapping symbol.
 */
static bool isTextData(const ElfLayout &Layout, uint64_t Address) {
    if (Address >= Layout.Sections[Layout.TextIndex].Size)
        return false;
    auto It = std::upper_bound(Layout.Mappings.begin(), Layout.Mappings.end(), Address,
                               [](uint64_t A, const MappingSymbol &B) { return A < B.Address; });
    return It != Layout.Mappings.begin() && std::prev(It)->Kind == EntryKind::Data;
}

/**
 * Read ELF32 REL relocation entries and record the offset and relocation type
 * for each relocation whose place is in .text (identified by sh_info). These
 * entries tell the instruction pass which bytes must be preserved for the linker.
 */
bool collectTextRelocations(StringRef Bytes, const ElfLayout &Layout,
                            std::unordered_map<uint64_t, unsigned> &Relocs) {
    const auto &Text = Layout.Sections[Layout.TextIndex];
    for (const ElfSection &S : Layout.Sections) {
        if (S.Type != ELF::SHT_REL && S.Type != ELF::SHT_RELA)
            continue;
        if (S.Type != ELF::SHT_REL || S.EntSize != 8 || S.Size % 8 || S.Info >= Layout.ShNum ||
            S.Link >= Layout.ShNum)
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
 * Update relocation places and supported addends using the new address map.
 * REL entries store their addends in the referenced instruction or data bytes.
 * Use original symbol values to repair supported references into .text,
 * including embedded data and .ARM.exidx PREL31 entries. This must run before
 * fixSymbols() and before changing the physical ELF section offsets.
 */
static bool fixRelocations(std::string &Bytes, const ElfLayout &Layout, const AddressMap &Map,
                           std::vector<char> &CodeBytes) {
    for (const ElfSection &S : Layout.Sections) {
        if (S.Type != ELF::SHT_REL)
            continue;
        const ElfSection &Target = Layout.Sections[S.Info];
        const ElfSection &Symtab = Layout.Sections[S.Link];
        if (Symtab.Type != ELF::SHT_SYMTAB || Symtab.EntSize != 16 || Symtab.Size % 16)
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

            bool DataInText = PlaceInText && isTextData(Layout, Offset);
            if (PlaceInText) {
                auto NewPlace = Map.find(Offset);
                if (NewPlace == Map.end())
                    return fail("Relocation place is not a mapped code or data address");
                support::endian::write32le(R, NewPlace->second);
                if (!DataInText) {
                    // Only unchanged 32-bit instructions can retain their relocation.
                    if (SymbolInText &&
                        (SymType == ELF::STT_SECTION || Type == ELF::R_ARM_THM_MOVW_ABS_NC ||
                         Type == ELF::R_ARM_THM_MOVT_ABS))
                        return fail(
                            "Instruction relocation with a code-address addend is not supported");
                    continue;
                }
                // Embedded data uses the same addend logic as ordinary .data.
            }

            if (!SymbolInText || Type == ELF::R_ARM_NONE)
                continue;

            // Data references to code, including .ARM.exidx PREL31 entries.
            // If the addend points inside .text, map the target as well as the symbol.
            if (Type != ELF::R_ARM_ABS32 && Type != ELF::R_ARM_REL32 && Type != ELF::R_ARM_PREL31)
                return fail("Unsupported relocation referencing .text");
            if (Target.Type == ELF::SHT_NOBITS || uint64_t(Offset) + 4 > Target.Size)
                return fail("Invalid data relocation place");
            char *Place = Bytes.data() + Target.Offset + Offset;
            uint32_t Raw = support::endian::read32le(Place);
            bool Prel31 = Type == ELF::R_ARM_PREL31;
            int64_t Addend =
                Prel31 ? int64_t(Raw & 0x3fffffff) - ((Raw & 0x40000000) ? (1LL << 30) : 0)
                       : int64_t(Raw) - ((Raw & 0x80000000) ? (1LL << 32) : 0);

            uint64_t OldBase = SymType == ELF::STT_FUNC ? Value & ~1u : Value;
            int64_t OldTarget = int64_t(OldBase) + Addend;
            if (OldTarget < 0)
                return fail("Unsupported negative code-reference target");
            auto NewBase = Map.find(OldBase);
            uint64_t TargetAddress = uint64_t(OldTarget);
            // An odd code pointer may carry the Thumb bit; an odd data address
            // is a real byte offset and must not be rounded down.
            uint64_t ThumbBit = 0;
            if ((TargetAddress & 1) && !isTextData(Layout, TargetAddress)) {
                ThumbBit = 1;
                TargetAddress &= ~1ULL;
            }
            auto NewTarget = Map.find(TargetAddress);
            if (NewBase == Map.end() || NewTarget == Map.end())
                return fail("Code-reference addend does not point to a mapped address");
            uint64_t Base = SymType == ELF::STT_SECTION ? OldBase : NewBase->second;
            int64_t NewAddend = int64_t(NewTarget->second) + ThumbBit - int64_t(Base);
            if (Prel31 && (NewAddend < -(1LL << 30) || NewAddend >= (1LL << 30)))
                return fail("PREL31 addend out of range");
            if (!Prel31 && (NewAddend < INT32_MIN || NewAddend > INT32_MAX))
                return fail("Data relocation addend out of range");
            uint32_t NewRaw = static_cast<uint32_t>(NewAddend);
            if (Prel31)
                NewRaw = (Raw & 0x80000000u) | (NewRaw & 0x7fffffffu);
            if (DataInText) {
                // .text will be replaced, so patch its new buffer rather than
                // the original section bytes that will be discarded.
                uint64_t NewPlace = Map.at(Offset);
                if (NewPlace + 4 > CodeBytes.size())
                    return fail("Mapped data relocation is out of range");
                support::endian::write32le(CodeBytes.data() + NewPlace, NewRaw);
            } else {
                support::endian::write32le(Place, NewRaw);
            }
        }
    }
    return true;
}

/**
 * Update the section-relative values and sizes of symbols in .text using the
 * address map. Leave section symbols unchanged and preserve bit zero of ARM
 * Thumb function symbols. Recompute nonzero sizes from mapped start/end offsets.
 */
static bool fixSymbols(std::string &Bytes, const ElfLayout &Layout, const AddressMap &Map) {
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
                return fail("Symbol boundary is not a mapped code or data address");
            support::endian::write32le(Sym + 4, NewStart->second | Thumb);
            if (Size)
                support::endian::write32le(Sym + 8, NewEnd->second - NewStart->second);
        }
    }
    return true;
}

/**
 * Update e_shoff and affected section headers after replacing .text. These
 * are physical offsets from the start of the ELF file, unlike st_value and
 * r_offset in a relocatable object. Also record the new .text section size.
 */
static bool fixSectionHeaders(std::string &Bytes, const ElfLayout &Layout, uint64_t Added,
                              uint64_t NewTextSize) {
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
 * Create the rewritten ELF object using the encoded .text buffer. Repair
 * relocations and symbols while the original file offsets are still valid,
 * replace .text, pad outside it to preserve later section alignment, and
 * update section headers before writing the output file.
 */
bool writeElf(StringRef OutputPath, const ObjectFile &Obj, std::vector<char> &CodeBytes,
              const ElfLayout &Layout, const AddressMap &Map) {
    std::string Bytes = Obj.getData().str();
    const ElfSection &Text = Layout.Sections[Layout.TextIndex];
    if (CodeBytes.size() < Text.Size || CodeBytes.size() > UINT32_MAX)
        return fail("Only same-size or growing .text is supported for now");

    auto End = Map.find(Text.Size);
    if (End == Map.end() || End->second != CodeBytes.size())
        return fail("Encoded .text size does not match the planned layout");

    // Repair section-relative references while the original file offsets are valid.
    // Relocations must come first because their addends use the old symbol values.
    if (!fixRelocations(Bytes, Layout, Map, CodeBytes) || !fixSymbols(Bytes, Layout, Map))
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
    outs() << "Wrote ELF: " << OutputPath << " (.text: " << Text.Size << " -> " << CodeBytes.size()
           << " bytes)\n";
    return true;
}
