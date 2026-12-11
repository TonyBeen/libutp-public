cmake_minimum_required(VERSION 3.10)

project(libutp VERSION 2.8.1 LANGUAGES C CXX)

include(CTest)

option(UTP_BUILD_LIBRARY "Build the libutp library" ON)
option(UTP_BUILD_SHARED "Build libutp as a shared library" OFF)
option(UTP_BUILD_NTRS "Build the NTRS service executables" OFF)

if(UTP_BUILD_LIBRARY)
    set(UTP_BUILD_SHARED "${UTP_BUILD_SHARED}" CACHE BOOL "Build libutp as a shared library" FORCE)
    add_subdirectory(utp)
    if(NOT TARGET eular::utp)
        add_library(eular::utp ALIAS utp)
    endif()
endif()

if(UTP_BUILD_NTRS)
    message(FATAL_ERROR "NTRS service sources are not part of this repository")
endif()
