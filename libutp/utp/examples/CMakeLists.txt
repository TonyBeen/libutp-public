find_package(Threads REQUIRED)

set(UTP_EXAMPLES
    utp_echo_server
    utp_echo_client
    ntrs_natc
    nat_punch
)

add_executable(utp_echo_server echo_server.c)
add_executable(utp_echo_client echo_client.c)
add_executable(ntrs_natc ntrs_natc.cpp)
add_executable(nat_punch nat_punch.cpp)

foreach(example_target IN LISTS UTP_EXAMPLES)
    target_link_libraries(${example_target} PRIVATE utp event_core Threads::Threads)
    target_include_directories(${example_target} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../3rd")
    target_compile_features(${example_target} PRIVATE c_std_11)
    utp_apply_toolchain_flags(${example_target} UTP_SANITIZER_FLAGS)
    if(MSVC OR CMAKE_C_SIMULATE_ID STREQUAL "MSVC")
        target_compile_options(${example_target} PRIVATE /utf-8 /W4 /WX)
    elseif(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        if(example_target STREQUAL "ntrs_natc" OR example_target STREQUAL "nat_punch")
            target_compile_options(${example_target} PRIVATE -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow
                -Wformat=2)
            if(example_target STREQUAL "ntrs_natc")
                # 日志桥接会透传受控的可变格式串；保留格式检查，但不将该项升级为错误。
                set_source_files_properties(ntrs_natc.cpp PROPERTIES
                    COMPILE_OPTIONS "-Wno-error=format-nonliteral")
            endif()
        else()
            target_compile_options(${example_target} PRIVATE -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow
                -Wstrict-prototypes -Wmissing-prototypes -Wformat=2)
        endif()
    endif()
endforeach()

target_compile_features(nat_punch PRIVATE cxx_std_11)
if(NOT MSVC AND NOT CMAKE_CXX_SIMULATE_ID STREQUAL "MSVC" AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(nat_punch PRIVATE -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow -Wformat=2
        -Wno-error=format-nonliteral)
endif()

target_compile_features(ntrs_natc PRIVATE cxx_std_11)

if(WIN32)
    target_link_libraries(nat_punch PRIVATE ws2_32)
endif()
