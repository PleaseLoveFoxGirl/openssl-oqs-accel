cmake_minimum_required(VERSION 3.23)
# WDK's desktop linker defaults cannot produce a CMake user-mode test executable.
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
project(OOA_WINDOWS_KERNEL LANGUAGES C)
if(NOT MSVC OR NOT WIN32)
    message(FATAL_ERROR "The Windows kernel build requires MSVC and WDK")
endif()
if(NOT CMAKE_GENERATOR_TOOLSET MATCHES "WindowsKernelModeDriver")
    message(FATAL_ERROR "Configure with -T WindowsKernelModeDriver10.0 and an installed WDK")
endif()

set(OOA_DIR "${CMAKE_CURRENT_SOURCE_DIR}/..")
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_MSVC_RUNTIME_LIBRARY "")
file(GLOB OOA_MLKEM_SOURCES CONFIGURE_DEPENDS "${OOA_DIR}/src/ooa_mlkem*.c")
list(FILTER OOA_MLKEM_SOURCES EXCLUDE REGEX "_debug\\.c$")
set(OOA_XKCP_DIR "${OOA_DIR}/xkcp")
set(OOA_WDK_ROOT "" CACHE PATH "WDK installation root")
set(OOA_WDK_VERSION "" CACHE STRING "WDK version, for example 10.0.28000.0")
if(NOT OOA_WDK_ROOT OR NOT OOA_WDK_VERSION)
    message(FATAL_ERROR "Set OOA_WDK_ROOT and OOA_WDK_VERSION to an installed WDK")
endif()
string(TOLOWER "${CMAKE_GENERATOR_PLATFORM}" OOA_WDK_ARCH)
set(OOA_WDK_INCLUDE "${OOA_WDK_ROOT}/Include/${OOA_WDK_VERSION}")
set(OOA_WDK_LIB "${OOA_WDK_ROOT}/Lib/${OOA_WDK_VERSION}/km/${OOA_WDK_ARCH}")
find_path(OOA_WDK_KM_INCLUDE ntddk.h PATHS "${OOA_WDK_INCLUDE}/km" NO_DEFAULT_PATH REQUIRED)
find_path(OOA_WDK_SHARED_INCLUDE warning.h PATHS "${OOA_WDK_INCLUDE}/shared" NO_DEFAULT_PATH REQUIRED)
find_path(OOA_WDK_CRT_INCLUDE string.h PATHS "${OOA_WDK_KM_INCLUDE}/crt" NO_DEFAULT_PATH REQUIRED)
find_library(OOA_NTOSKRNL ntoskrnl PATHS "${OOA_WDK_LIB}" NO_DEFAULT_PATH REQUIRED)
find_library(OOA_CNG cng PATHS "${OOA_WDK_LIB}" NO_DEFAULT_PATH REQUIRED)
find_library(OOA_BUFFER_OVERFLOW BufferOverflowK PATHS "${OOA_WDK_LIB}" NO_DEFAULT_PATH REQUIRED)

add_library(ooa_wdk SHARED
    ooa_wdk.c ooa_wdk.def
    "${OOA_DIR}/src/ooa.c" "${OOA_DIR}/src/ooa_selftest.c"
    "${OOA_DIR}/src/ooa_platform.c" "${OOA_DIR}/src/ooa_fips202.c"
    "${OOA_DIR}/src/ooa_keccak.c" ${OOA_MLKEM_SOURCES})
target_include_directories(ooa_wdk BEFORE PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}" "${OOA_WDK_CRT_INCLUDE}")
target_include_directories(ooa_wdk PRIVATE
    "${OOA_DIR}/include" "${OOA_DIR}/src"
    "${OOA_DIR}/mlkem/512" "${OOA_DIR}/mlkem/768" "${OOA_DIR}/mlkem/1024"
    "${OOA_XKCP_DIR}" "${OOA_WDK_KM_INCLUDE}" "${OOA_WDK_SHARED_INCLUDE}")
target_compile_definitions(ooa_wdk PRIVATE
    MLK_CONFIG_FILE="ooa_mlkem_config.h" OOA_WINDOWS_KERNEL OOA_BUILD_DRIVER)
target_compile_options(ooa_wdk PRIVATE /kernel /W4 /WX /utf-8 /guard:cf /sdl /Zp8)
target_link_libraries(ooa_wdk PRIVATE
    "${OOA_NTOSKRNL}" "${OOA_CNG}" "${OOA_BUFFER_OVERFLOW}")
target_link_options(ooa_wdk PRIVATE
    /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /MANIFEST:NO
    /guard:cf /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA)
set_target_properties(ooa_wdk PROPERTIES
    PREFIX "" SUFFIX ".sys" OUTPUT_NAME ooa
    VS_CONFIGURATION_TYPE Driver
    VS_GLOBAL_DriverType WDM VS_GLOBAL_DriverTargetPlatform Desktop
    VS_GLOBAL_SignMode Off
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/artifacts"
    ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/artifacts"
    ARCHIVE_OUTPUT_NAME ooa_wdk_import)

option(OOA_BUILD_CONSUMER_TEST "Build an external Windows kernel ABI consumer" OFF)
if(OOA_BUILD_CONSUMER_TEST)
    add_library(ooa_wdk_consumer SHARED ooa_wdk_consumer.c)
    target_include_directories(ooa_wdk_consumer BEFORE PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}" "${OOA_WDK_CRT_INCLUDE}")
    target_include_directories(ooa_wdk_consumer PRIVATE
        "${OOA_DIR}/include" "${OOA_WDK_KM_INCLUDE}" "${OOA_WDK_SHARED_INCLUDE}")
    target_compile_definitions(ooa_wdk_consumer PRIVATE
        OOA_WINDOWS_KERNEL OOA_USE_DRIVER)
    target_compile_options(ooa_wdk_consumer PRIVATE
        /kernel /W4 /WX /utf-8 /guard:cf /sdl /Zp8)
    target_link_libraries(ooa_wdk_consumer PRIVATE ooa_wdk
        "${OOA_NTOSKRNL}" "${OOA_CNG}" "${OOA_BUFFER_OVERFLOW}")
    target_link_options(ooa_wdk_consumer PRIVATE
        /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /MANIFEST:NO
        /guard:cf /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA)
    set_target_properties(ooa_wdk_consumer PROPERTIES
        PREFIX "" SUFFIX ".sys" OUTPUT_NAME ooa_consumer
        VS_CONFIGURATION_TYPE Driver
        VS_GLOBAL_DriverType WDM VS_GLOBAL_DriverTargetPlatform Desktop
        VS_GLOBAL_SignMode Off
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/artifacts")
endif()
