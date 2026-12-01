# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
# fail if the EMV library's symbol table (defined or undefined
# symbols) names any cryptographic code. Run with -DNM=<nm> -DLIB=<archive>.
execute_process(COMMAND ${NM} ${LIB} OUTPUT_VARIABLE syms RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
  message(FATAL_ERROR "no_crypto_check: ${NM} ${LIB} failed (${rc})")
endif()
string(TOLOWER "${syms}" lsyms)
string(REGEX MATCHALL "[^\n]*(psa_|mbedtls|tinycrypt|tc_aes|tc_sha|mimc_des|ecdsa|ecdh|hkdf|aes|sha1|sha256|cmac|hmac)[^\n]*"
       hits "${lsyms}")
if(hits)
  message(FATAL_ERROR "P4-19: the EMV library names crypto code:\n${hits}")
endif()
string(REGEX MATCH "emv_nfcs_read" own "${syms}")
if(NOT own)
  message(FATAL_ERROR "no_crypto_check: emv_nfcs_read not in ${LIB}: wrong archive?")
endif()
message(STATUS "P4-19 link check: no crypto symbol in ${LIB}")
