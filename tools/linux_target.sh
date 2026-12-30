# Sourced by the library, CLI and interoperability builds from the repository root.
case "$(uname -sm)" in
    "Linux x86_64") linux_target=x86_64-unknown-linux-gnu; elf_machine=X86-64 ;;
    "Linux aarch64") linux_target=aarch64-unknown-linux-gnu; elf_machine=AArch64 ;;
    *) echo "This build requires Linux x86-64 or ARM64." >&2; exit 1 ;;
esac

compile_linux_core() {
    local source=$1 object=$2
    clang-18 --target="$linux_target" -O2 -fPIC -mllvm -disable-loop-idiom-all \
        -c "$source" -o "$object"
    if [[ $elf_machine == AArch64 ]]; then
        clang-18 --target="$linux_target" -std=c17 -Wall -Wextra -Werror -O2 -fPIC \
            -ffreestanding -fno-stack-protector -c tools/linux_arm64.c -o "$object.arm64"
        ld -r "$object" "$object.arm64" -o "$object.combined"
        objcopy --localize-symbol=bhash_linux_arm64 "$object.combined" "$object"
    fi
}
