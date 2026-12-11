cmake_minimum_required(VERSION 3.20)
set(CMAKE_POLICY_DEFAULT_CMP0091 NEW)
set(CMAKE_C_STANDARD_LIBRARIES_INIT "")
project(GM7Kernel LANGUAGES C)
set(CMAKE_C_STANDARD_LIBRARIES "")
set(GM7_ROOT "${CMAKE_CURRENT_LIST_DIR}/../..")
set(WDK_ROOT "C:/Program Files (x86)/Windows Kits/10" CACHE PATH "Windows Kits root")
file(GLOB WDK_HEADERS LIST_DIRECTORIES false "${WDK_ROOT}/Include/*/km/wdm.h")
if(NOT WDK_HEADERS)
    message(FATAL_ERROR "Install the Microsoft WDK matching an installed SDK")
endif()
list(SORT WDK_HEADERS COMPARE NATURAL ORDER DESCENDING)
list(GET WDK_HEADERS 0 WDK_HEADER)
get_filename_component(WDK_KM_DIR "${WDK_HEADER}" DIRECTORY)
get_filename_component(WDK_VERSION_DIR "${WDK_KM_DIR}" DIRECTORY)
get_filename_component(WDK_VERSION "${WDK_VERSION_DIR}" NAME)
set(WDK_LIB "${WDK_ROOT}/Lib/${WDK_VERSION}/km/x64")
foreach(lib ntoskrnl.lib Cng.lib BufferOverflowK.lib)
    if(NOT EXISTS "${WDK_LIB}/${lib}")
        message(FATAL_ERROR "Missing WDK kernel library: ${WDK_LIB}/${lib}")
    endif()
endforeach()
message(STATUS "WDK version: ${WDK_VERSION}")
set(KERNEL_SOURCES
    "${GM7_ROOT}/src/selftest.c" "${GM7_ROOT}/src/sm3.c"
    "${GM7_ROOT}/src/sm4.c" "${GM7_ROOT}/src/sm4_modes.c"
    "${GM7_ROOT}/src/gf128.c" "${GM7_ROOT}/src/ghash.c" "${GM7_ROOT}/src/sm4_aead.c"
    "${GM7_ROOT}/src/sm2_core.c" "${GM7_ROOT}/src/sm2_z256.c" "${GM7_ROOT}/src/sm2.c"
    "${GM7_ROOT}/src/sm2_extra.c" "${GM7_ROOT}/src/sm9_base.c"
    "${GM7_ROOT}/src/zuc.c" "${GM7_ROOT}/src/version.c"
    "${GM7_ROOT}/lib_math_security/lib_math/src/lifox_math.c"
    "${GM7_ROOT}/lib_math_security/lib_security/src/lifox_security.c"
    gm7_driver.c)
add_library(gm7_kernel SHARED ${KERNEL_SOURCES})
target_include_directories(gm7_kernel PRIVATE
    "${GM7_ROOT}/include"
    "${GM7_ROOT}/lib_math_security/lib_math/include"
    "${GM7_ROOT}/lib_math_security/lib_security/include"
    "${WDK_VERSION_DIR}/km" "${WDK_VERSION_DIR}/shared" "${WDK_VERSION_DIR}/um")
target_compile_definitions(gm7_kernel PRIVATE
    _KERNEL_MODE=1 _AMD64_=1 LIFOX_KERNEL=1 ENABLE_SM4_CCM=1 NTDDI_VERSION=0x0A00000C _WIN32_WINNT=0x0A00)
target_compile_options(gm7_kernel PRIVATE /kernel /W4 /WX /utf-8 /sdl /GS /guard:cf /Oi /Gy)
set_target_properties(gm7_kernel PROPERTIES
    PREFIX "" OUTPUT_NAME gm7 SUFFIX ".sys"
    C_STANDARD 11 C_STANDARD_REQUIRED YES C_EXTENSIONS NO
    MSVC_RUNTIME_LIBRARY "")
file(STRINGS "${GM7_ROOT}/kernel/gm7_exports.c" KERNEL_EXPORTS
    REGEX "^EXPORT_SYMBOL_GPL\\([A-Za-z_][A-Za-z0-9_]*\\);$")
set(KERNEL_DEF "LIBRARY gm7\nEXPORTS\n")
foreach(entry IN LISTS KERNEL_EXPORTS)
    string(REGEX REPLACE "^EXPORT_SYMBOL_GPL\\(([A-Za-z_][A-Za-z0-9_]*)\\);$" "    \\1\n" entry "${entry}")
    string(APPEND KERNEL_DEF "${entry}")
endforeach()
file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/gm7_kernel.def" CONTENT "${KERNEL_DEF}")
target_link_options(gm7_kernel PRIVATE
    /DRIVER /KERNEL /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /MANIFEST:NO
    /INCREMENTAL:NO /OPT:NOREF /GUARD:CF /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA
    "/DEF:${CMAKE_CURRENT_BINARY_DIR}/gm7_kernel.def")
target_link_libraries(gm7_kernel PRIVATE
    "${WDK_LIB}/ntoskrnl.lib" "${WDK_LIB}/Cng.lib" "${WDK_LIB}/BufferOverflowK.lib")
