use crate::loader::bare_import;

const NORETURN_IMPORTS: [&str; 42] = [
    "ExitProcess",
    "ExitThread",
    "FreeLibraryAndExitThread",
    "TerminateProcess",
    "RaiseFailFastException",
    "RtlExitUserProcess",
    "RtlExitUserThread",
    "RtlRaiseStatus",
    "RtlFailFast2",
    "_CxxThrowException",
    "__fastfail",
    "__stack_chk_fail",
    "__stack_chk_fail_local",
    "__chk_fail",
    "__assert_fail",
    "__assert_rtn",
    "__cxa_throw",
    "__cxa_rethrow",
    "__cxa_bad_cast",
    "__cxa_bad_typeid",
    "__cxa_throw_bad_array_new_length",
    "__cxa_pure_virtual",
    "_Unwind_Resume",
    "__libc_start_main",
    "abort",
    "exit",
    "_exit",
    "_Exit",
    "quick_exit",
    "longjmp",
    "_longjmp",
    "siglongjmp",
    "__longjmp_chk",
    "pthread_exit",
    "err",
    "errx",
    "verr",
    "verrx",
    "__fortify_fail",
    "_ZSt9terminatev",
    "_invalid_parameter_noinfo_noreturn",
    "_invoke_watson",
];

const NORETURN_PATTERNS: [&str; 9] = [
    "9panicking5panic",
    "9panicking9panic_fmt",
    "9panicking18panic_bounds_check",
    "20rust_panic_with_hook",
    "13unwrap_failed",
    "13expect_failed",
    "18handle_alloc_error",
    "rust_begin_unwind",
    "__rust_start_panic",
];

pub(super) fn never_returns(import_name: &str) -> bool {
    let function = bare_import(import_name);
    let cxx_throw = function.starts_with("_ZSt") && function.contains("__throw_");
    NORETURN_IMPORTS.contains(&function)
        || cxx_throw
        || NORETURN_PATTERNS
            .iter()
            .any(|pattern| function.contains(pattern))
}
