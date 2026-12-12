#ifndef BINARY_SILHOUETTE_ELF_REWRITE_H
#define BINARY_SILHOUETTE_ELF_REWRITE_H

#include <cstdint>
#include <unordered_map>
#include <vector>

#include "llvm/ADT/StringRef.h"
#include "llvm/Object/ObjectFile.h"
#include "llvm/Support/Error.h"

// .text can contain both Thumb instructions and embedded data.
enum class EntryKind { Instruction, Data };

struct MappingSymbol {
    uint64_t Address;
    EntryKind Kind;
};

// Map instruction boundaries and embedded data bytes to their new addresses.
using AddressMap = std::unordered_map<uint64_t, uint64_t>;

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
    std::vector<MappingSymbol> Mappings;
};

// Print an error and return false.
bool fail(llvm::StringRef Message);

// Read and validate the original ELF and section layout.
bool readElfLayout(const llvm::object::ObjectFile &Obj, ElfLayout &Layout,
                   llvm::ExitOnError &ExitOnErr);

// Collect sorted Thumb code/data intervals from the symbol table.
bool collectMappingSymbols(llvm::StringRef Bytes, ElfLayout &Layout);

// Collect the offsets and types of relocations applied to .text.
bool collectTextRelocations(llvm::StringRef Bytes, const ElfLayout &Layout,
                            std::unordered_map<uint64_t, unsigned> &Relocs);

// Write the new .text and repair the surrounding ELF metadata.
bool writeElf(llvm::StringRef OutputPath, const llvm::object::ObjectFile &Obj,
              std::vector<char> &CodeBytes, const ElfLayout &Layout, const AddressMap &Map);

#endif // BINARY_SILHOUETTE_ELF_REWRITE_H
