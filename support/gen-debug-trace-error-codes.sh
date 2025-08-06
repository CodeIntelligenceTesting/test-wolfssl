#!/bin/sh

awk '
BEGIN {
    print("/* automatically generated, do not edit */") > "ci/debug-trace-error-codes.h";
    print("#ifndef CI_DEBUG_TRACE_ERROR_CODES_H") >> "ci/debug-trace-error-codes.h";
    print("#define CI_DEBUG_TRACE_ERROR_CODES_H") >> "ci/debug-trace-error-codes.h";
    print("") >> "ci/debug-trace-error-codes.h";

    print("/* automatically generated, do not edit */") > "ci/debug-untrace-error-codes.h";
    print("#ifdef CI_DEBUG_TRACE_ERROR_CODES_H") >> "ci/debug-untrace-error-codes.h";
    print("#undef CI_DEBUG_TRACE_ERROR_CODES_H") >> "ci/debug-untrace-error-codes.h";
}
{
    if (match($0, "^[[:space:]]+([A-Z][A-Z0-9_]+)[[:space:]]*=[[:space:]]*(-[0-9]+)[,[:space:]]", errcode_a)) {
        if ((errcode_a[1] == "MIN_CODE_E") ||
            (errcode_a[1] == "WC_LAST_E") ||
            (errcode_a[1] == "MAX_CODE_E"))
        {
            next;
        }
        printf("#define %s WC_ERR_TRACE(%s)\n#define CONST_NUM_ERR_%s (%s)\n", errcode_a[1], errcode_a[1], errcode_a[1], errcode_a[2]) >> "ci/debug-trace-error-codes.h";
        printf("#undef %s\n#undef CONST_NUM_ERR_%s\n", errcode_a[1], errcode_a[1]) >> "ci/debug-untrace-error-codes.h";
    }
}
END {
    print("") >> "ci/debug-trace-error-codes.h";
    print("#endif /* CI_DEBUG_TRACE_ERROR_CODES_H */") >> "ci/debug-trace-error-codes.h";

    print("") >> "ci/debug-untrace-error-codes.h";
    print("#endif /* CI_DEBUG_TRACE_ERROR_CODES_H */") >> "ci/debug-untrace-error-codes.h";
}' ci/wolfcrypt/error-crypt.h ci/error-ssl.h
