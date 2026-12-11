include_guard(GLOBAL)

function(utp_add_mbedtls)
    if(TARGET utp_mbedcrypto)
        return()
    endif()

    set(UTP_MBEDTLS_ROOT "${CMAKE_CURRENT_LIST_DIR}/../3rd/mbedtls" CACHE PATH
        "Path to the bundled Mbed TLS source tree")
    if(NOT EXISTS "${UTP_MBEDTLS_ROOT}/CMakeLists.txt")
        message(FATAL_ERROR "Mbed TLS source tree not found: ${UTP_MBEDTLS_ROOT}")
    endif()

    # Build only the static libraries needed by UTP and NTRS. Prefixing prevents
    # collisions when an embedding application also builds its own Mbed TLS.
    set(MBEDTLS_TARGET_PREFIX "utp_" CACHE STRING "Bundled Mbed TLS CMake target prefix" FORCE)
    set(ENABLE_PROGRAMS OFF CACHE BOOL "Disable Mbed TLS programs" FORCE)
    set(ENABLE_TESTING OFF CACHE BOOL "Disable Mbed TLS tests" FORCE)
    set(USE_STATIC_MBEDTLS_LIBRARY ON CACHE BOOL "Build static Mbed TLS libraries" FORCE)
    set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "Disable shared Mbed TLS libraries" FORCE)
    set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "Do not apply Mbed TLS warning policy to parent builds" FORCE)
    set(DISABLE_PACKAGE_CONFIG_AND_INSTALL ON CACHE BOOL "Disable nested Mbed TLS installation" FORCE)

    # Enable PSA Crypto configuration for Ed25519 support (UTP authentication)
    set(MBEDTLS_PSA_CRYPTO_CONFIG ON CACHE BOOL "Enable PSA Crypto configuration" FORCE)
    set(PSA_CRYPTO_CONFIG_FILE "${UTP_MBEDTLS_ROOT}/include/psa/crypto_config.h" CACHE FILEPATH "PSA Crypto config" FORCE)

    # Pass compile flags to enable PSA Crypto Config and Ed25519
    if(NOT MBEDTLS_COMPILE_OPTIONS)
        set(MBEDTLS_COMPILE_OPTIONS)
    endif()
    list(APPEND MBEDTLS_COMPILE_OPTIONS
        "-DMBEDTLS_PSA_CRYPTO_CONFIG"
        "-DPSA_WANT_ALG_PURE_EDDSA=1"
        "-DPSA_WANT_ECC_TWISTED_EDWARDS_255=1"
    )

    add_subdirectory("${UTP_MBEDTLS_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/_deps/mbedtls" EXCLUDE_FROM_ALL)

    # Apply flags to mbedtls targets
    target_compile_options(utp_mbedcrypto PRIVATE ${MBEDTLS_COMPILE_OPTIONS})
    if(TARGET utp_mbedx509)
        target_compile_options(utp_mbedx509 PRIVATE ${MBEDTLS_COMPILE_OPTIONS})
    endif()
    if(TARGET utp_mbedtls)
        target_compile_options(utp_mbedtls PRIVATE ${MBEDTLS_COMPILE_OPTIONS})
    endif()

    # Propagate compile definitions to targets using mbedtls
    target_compile_definitions(utp_mbedcrypto PRIVATE
        MBEDTLS_PSA_CRYPTO_CONFIG
        PSA_WANT_ALG_PURE_EDDSA=1
        PSA_WANT_ECC_TWISTED_EDWARDS_255=1
    )

    if(NOT TARGET utp_mbedcrypto OR NOT TARGET utp_mbedx509 OR NOT TARGET utp_mbedtls)
        message(FATAL_ERROR "Bundled Mbed TLS did not create the expected targets")
    endif()
endfunction()
