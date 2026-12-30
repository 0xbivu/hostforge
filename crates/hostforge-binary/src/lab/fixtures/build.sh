#!/bin/sh
# Regenerate the checked-in synthetic fixtures. The images are never executed.
set -eu
cd "$(dirname "$0")"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
compiler=${CLANG:-clang}
linker=${RUST_LLD:-$(rustc --print target-libdir)/../bin/rust-lld}
lipo=${LLVM_LIPO:-llvm-lipo}
"$compiler" --target=x86_64-linux-gnu -c x86.S -o "$scratch/elf.o"
"$linker" -flavor gnu -pie --no-dynamic-linker --build-id=sha1 -z noexecstack -z relro -z now \
    -e hostforge_fixture "$scratch/elf.o" -o fixture.elf

"$compiler" --target=x86_64-windows-gnu -c x86.S -o "$scratch/dependency.obj"
"$linker" -flavor link /nologo /brepro /dll /noentry /nodefaultlib \
    /export:hostforge_dependency=hostforge_fixture /out:"$scratch/fixture-dependency.dll" \
    /implib:"$scratch/dependency.lib" "$scratch/dependency.obj"
"$compiler" --target=x86_64-windows-gnu -DHOSTFORGE_FIXTURE_PE_IMPORT -c x86.S -o "$scratch/pe.obj"
"$linker" -flavor link /nologo /brepro /entry:hostforge_fixture /subsystem:console /nodefaultlib \
    /dynamicbase /nxcompat /version:1.2 /export:hostforge_fixture /include:hostforge_dependency_reference \
    /out:fixture.pe /implib:"$scratch/fixture.lib" "$scratch/pe.obj" "$scratch/dependency.lib"

for arch in x86_64 arm64; do
    source=x86.S
    if [ "$arch" = arm64 ]; then source=aarch64.S; fi
    "$compiler" --target="$arch-apple-macos12" -c "$source" -o "$scratch/$arch.o"
    "$linker" -flavor darwin -arch "$arch" -platform_version macos 12.0 12.0 -e _hostforge_fixture \
        -adhoc_codesign "$scratch/$arch.o" -o "$scratch/$arch.macho"
done
"$lipo" -create "$scratch/x86_64.macho" "$scratch/arm64.macho" -output fixture.universal

"$compiler" --target=aarch64-linux-gnu -c aarch64.S -o "$scratch/arm64-elf.o"
"$linker" -flavor gnu -pie --no-dynamic-linker -z noexecstack -z relro -z now \
    -e _hostforge_fixture "$scratch/arm64-elf.o" -o fixture-arm64.elf
"$compiler" --target=aarch64-windows-msvc -c aarch64.S -o "$scratch/arm64-pe.obj"
"$linker" -flavor link /nologo /brepro /entry:_hostforge_fixture /subsystem:console /nodefaultlib \
    /dynamicbase /nxcompat /out:fixture-arm64.pe "$scratch/arm64-pe.obj"

"$compiler" --target=i386-linux-gnu -c x86.S -o "$scratch/elf32.o"
"$linker" -flavor gnu -m elf_i386 -z noexecstack -e hostforge_fixture "$scratch/elf32.o" -o fixture32.elf

"$compiler" --target=i686-windows-gnu -c x86.S -o "$scratch/pe32.obj"
"$linker" -flavor link /nologo /brepro /dll /noentry /nodefaultlib /safeseh:no \
    /version:2.3 /export:hostforge_fixture /out:fixture32.pe /implib:"$scratch/fixture32.lib" "$scratch/pe32.obj"

"$compiler" --target=i386-apple-macos10.13 -c x86.S -o fixture32.macho
chmod a-x fixture.elf fixture.pe fixture.universal fixture32.elf fixture32.pe fixture32.macho \
    fixture-arm64.elf fixture-arm64.pe
