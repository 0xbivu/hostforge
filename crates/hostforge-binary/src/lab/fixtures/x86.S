.text
#if defined(__APPLE__) || (defined(_WIN32) && defined(__i386__))
.globl _hostforge_fixture
_hostforge_fixture:
#else
.globl hostforge_fixture
hostforge_fixture:
#endif
    mov $42, %eax
    ret
#ifdef HOSTFORGE_FIXTURE_PE_IMPORT
.section .rdata,"dr"
.globl hostforge_dependency_reference
hostforge_dependency_reference:
    .quad __imp_hostforge_dependency
#endif
#ifndef __APPLE__
#ifndef _WIN32
.section .note.GNU-stack,"",@progbits
#endif
#endif
