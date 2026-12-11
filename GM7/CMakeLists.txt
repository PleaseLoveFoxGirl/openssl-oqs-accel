cmake_minimum_required(VERSION 3.20)
project(GM7 VERSION 0.2.0 LANGUAGES C)

include(GNUInstallDirs)
include(CTest)
option(GM7_BUILD_SHARED "Build sealed shared libraries" ON)
option(GM7_ENABLE_PQSEAL "Build PQSeal when OpenSSL 3 and liboqs are available" ON)
option(GM7_REQUIRE_PQSEAL "Fail instead of omitting incomplete PQSeal dependencies" OFF)
option(GM7_SANITIZE "Enable ASan and UBSan with GCC/Clang" OFF)
set(OQS_ROOT "" CACHE PATH "liboqs installation prefix")
set(GM7_OQS_REQUIRED_COMMIT "94b421ebb82405c843dba4e9aa521a56ee5a333d")

set(GM7_SOURCES
    src/sm3.c src/sm4.c src/sm4_modes.c src/gf128.c src/ghash.c src/sm4_aead.c
    src/sm2_core.c src/sm2_z256.c src/sm2.c src/sm2_extra.c src/sm9_base.c
    src/tls_codec.c src/x509_core.c src/zuc.c src/version.c src/selftest.c
    lib_math_security/lib_math/src/lifox_math.c
    lib_math_security/lib_security/src/lifox_security.c
)
set(GM7_INCLUDE_DIRS
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/lib_math_security/lib_math/include
    ${CMAKE_CURRENT_SOURCE_DIR}/lib_math_security/lib_security/include
)

function(gm7_compile_target target)
    target_include_directories(${target} PUBLIC ${GM7_INCLUDE_DIRS})
    target_compile_definitions(${target} PUBLIC ENABLE_SM4_CCM=1)
    # ELF visibility is sealed at the shared-library link boundary. Hidden
    # object symbols cannot be promoted by a linker version script.
    set_target_properties(${target} PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED YES
        C_EXTENSIONS NO POSITION_INDEPENDENT_CODE YES)
    if(MSVC)
        target_compile_options(${target} PRIVATE /utf-8 /W4 /WX /sdl /GS /guard:cf)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Werror
            -Wshadow -Wformat=2 -fno-strict-aliasing -fstack-protector-strong
            -ffunction-sections -fdata-sections)
        target_compile_definitions(${target} PRIVATE _FORTIFY_SOURCE=3)
    endif()
    if(GM7_SANITIZE)
        if(MSVC)
            message(FATAL_ERROR "GM7_SANITIZE requires GCC or Clang")
        endif()
        target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(${target} PUBLIC -fsanitize=address,undefined)
    endif()
endfunction()

function(gm7_seal_shared target export_name)
    set_target_properties(${target} PROPERTIES OUTPUT_NAME ${export_name}
        WINDOWS_EXPORT_ALL_SYMBOLS OFF C_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN YES)
    if(MSVC)
        target_link_options(${target} PRIVATE
            "/DEF:${CMAKE_CURRENT_SOURCE_DIR}/cmake/${export_name}.def"
            /OPT:NOREF /GUARD:CF /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA)
    elseif(UNIX)
        target_link_options(${target} PRIVATE
            "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/cmake/hidden.map"
            -Wl,--exclude-libs=ALL -Wl,-z,defs -Wl,-z,relro,-z,now
            -Wl,--no-undefined)
    endif()
endfunction()

add_library(gm7_objects OBJECT ${GM7_SOURCES})
gm7_compile_target(gm7_objects)
add_library(gm7_static STATIC $<TARGET_OBJECTS:gm7_objects>)
gm7_compile_target(gm7_static)
set_target_properties(gm7_static PROPERTIES OUTPUT_NAME gm7_static)
if(WIN32)
    target_link_libraries(gm7_static PUBLIC bcrypt)
endif()

if(GM7_BUILD_SHARED)
    add_library(gm7_shared SHARED $<TARGET_OBJECTS:gm7_objects>)
    gm7_compile_target(gm7_shared)
    gm7_seal_shared(gm7_shared gm7)
    if(WIN32)
        target_link_libraries(gm7_shared PRIVATE bcrypt)
    endif()
endif()

function(gm7_add_test name source)
    add_executable(${name} ${source})
    gm7_compile_target(${name})
    target_link_libraries(${name} PRIVATE gm7_static)
    if(MSVC)
        target_compile_definitions(${name} PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
    add_test(NAME ${name} COMMAND ${name})
endfunction()

if(BUILD_TESTING)
    gm7_add_test(gm7_coretest tests/coretest.c)
    target_compile_definitions(gm7_coretest PRIVATE GM7_TEST_SLOW)
    gm7_add_test(gm7_aeadtest tests/aeadtest.c)
    gm7_add_test(gm7_sm2test tests/sm2test.c)
    gm7_add_test(gm7_sm9tlstest tests/sm9tlstest.c)
    gm7_add_test(gm7_certtest tests/certtest.c)
    gm7_add_test(gm7_hardeningtest tests/hardeningtest.c)
    if(TARGET gm7_shared)
        add_executable(gm7_importtest tests/importtest.c)
        gm7_compile_target(gm7_importtest)
        target_link_libraries(gm7_importtest PRIVATE gm7_shared)
        add_test(NAME gm7_import COMMAND gm7_importtest)
        if(WIN32)
            add_custom_command(TARGET gm7_importtest POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    $<TARGET_FILE:gm7_shared> $<TARGET_FILE_DIR:gm7_importtest>)
        endif()
    endif()
    add_executable(lifox_coretest lib_math_security/tests/test_lifox.c)
    gm7_compile_target(lifox_coretest)
    target_compile_definitions(lifox_coretest PRIVATE $<$<C_COMPILER_ID:MSVC>:_CRT_SECURE_NO_WARNINGS>)
    target_link_libraries(lifox_coretest PRIVATE gm7_static)
    add_test(NAME lifox_core COMMAND lifox_coretest)
    add_executable(lifox_iotest lib_math_security/tests/test_io.c)
    gm7_compile_target(lifox_iotest)
    target_compile_definitions(lifox_iotest PRIVATE $<$<C_COMPILER_ID:MSVC>:_CRT_SECURE_NO_WARNINGS>)
    target_link_libraries(lifox_iotest PRIVATE gm7_static)
    add_test(NAME lifox_io COMMAND lifox_iotest)
    add_executable(pqseal_io_test PQSeal/tests/unit.c PQSeal/src/io.c)
    if(WIN32)
        target_sources(pqseal_io_test PRIVATE PQSeal/src/windows_compat.c)
    endif()
    gm7_compile_target(pqseal_io_test)
    set_target_properties(pqseal_io_test PROPERTIES C_STANDARD 11)
    target_include_directories(pqseal_io_test PRIVATE PQSeal/src PQSeal/include)
    target_link_libraries(pqseal_io_test PRIVATE $<$<PLATFORM_ID:Windows>:advapi32> $<$<PLATFORM_ID:Windows>:bcrypt>)
    target_compile_definitions(pqseal_io_test PRIVATE $<$<C_COMPILER_ID:MSVC>:_CRT_SECURE_NO_WARNINGS>)
    add_test(NAME pqseal_io COMMAND pqseal_io_test)
endif()

if(GM7_ENABLE_PQSEAL)
    find_package(OpenSSL 3 QUIET COMPONENTS Crypto)
    find_path(OQS_INCLUDE_DIR NAMES oqs/oqs.h HINTS "${OQS_ROOT}" PATH_SUFFIXES include)
    find_library(OQS_LIBRARY NAMES oqs HINTS "${OQS_ROOT}" PATH_SUFFIXES lib lib64)
    set(OQS_CONFIG_OK FALSE)
    if(OQS_INCLUDE_DIR AND EXISTS "${OQS_INCLUDE_DIR}/oqs/oqsconfig.h")
        file(STRINGS "${OQS_INCLUDE_DIR}/oqs/oqsconfig.h" OQS_VERSION_LINE
            REGEX "^#define OQS_VERSION_TEXT")
        if(OQS_VERSION_LINE MATCHES "\"0[.]14[.]0\"")
            set(OQS_CONFIG_OK TRUE)
        endif()
    endif()
    if(NOT OpenSSL_FOUND OR NOT OQS_INCLUDE_DIR OR NOT OQS_LIBRARY OR NOT OQS_CONFIG_OK)
        if(GM7_REQUIRE_PQSEAL)
            message(FATAL_ERROR "PQSeal requires OpenSSL >= 3 and liboqs ${GM7_OQS_REQUIRED_COMMIT}; set OQS_ROOT")
        endif()
        message(WARNING "PQSeal omitted: OpenSSL >= 3 and the pinned liboqs are not both available")
    else()
        set(PQSEAL_SOURCES PQSeal/src/pqseal.c PQSeal/src/io.c)
        if(WIN32)
            list(APPEND PQSEAL_SOURCES PQSeal/src/windows_compat.c)
        endif()
        add_library(pqseal_objects OBJECT ${PQSEAL_SOURCES})
        gm7_compile_target(pqseal_objects)
        set_target_properties(pqseal_objects PROPERTIES C_STANDARD 11)
        target_include_directories(pqseal_objects PUBLIC PQSeal/include PRIVATE PQSeal/src "${OQS_INCLUDE_DIR}")
        target_compile_definitions(pqseal_objects PRIVATE $<$<C_COMPILER_ID:MSVC>:_CRT_SECURE_NO_WARNINGS>)
        target_link_libraries(pqseal_objects PUBLIC OpenSSL::Crypto)
        add_library(pqseal_static STATIC $<TARGET_OBJECTS:pqseal_objects>)
        gm7_compile_target(pqseal_static)
        target_include_directories(pqseal_static PUBLIC PQSeal/include)
        target_link_libraries(pqseal_static PUBLIC OpenSSL::Crypto "${OQS_LIBRARY}")
        set_target_properties(pqseal_static PROPERTIES OUTPUT_NAME pqseal_static)
        set(PQSEAL_PLATFORM_LIBS)
        if(WIN32)
            list(APPEND PQSEAL_PLATFORM_LIBS bcrypt advapi32 crypt32 ws2_32)
        else()
            list(APPEND PQSEAL_PLATFORM_LIBS m)
        endif()
        target_link_libraries(pqseal_static PUBLIC ${PQSEAL_PLATFORM_LIBS})
        if(GM7_BUILD_SHARED)
            add_library(pqseal_shared SHARED $<TARGET_OBJECTS:pqseal_objects>)
            gm7_compile_target(pqseal_shared)
            gm7_seal_shared(pqseal_shared pqseal)
            target_link_libraries(pqseal_shared PRIVATE OpenSSL::Crypto "${OQS_LIBRARY}" ${PQSEAL_PLATFORM_LIBS})
        endif()
        add_executable(pqseal_cli PQSeal/src/main.c)
        gm7_compile_target(pqseal_cli)
        target_include_directories(pqseal_cli PRIVATE PQSeal/src)
        target_compile_definitions(pqseal_cli PRIVATE $<$<C_COMPILER_ID:MSVC>:_CRT_SECURE_NO_WARNINGS>)
        target_link_libraries(pqseal_cli PRIVATE pqseal_static)
        set_target_properties(pqseal_cli PROPERTIES OUTPUT_NAME pqseal ARCHIVE_OUTPUT_NAME pqseal_cli)
        if(BUILD_TESTING)
            find_package(Python3 COMPONENTS Interpreter QUIET)
            if(Python3_Interpreter_FOUND)
                add_test(NAME pqseal_integration COMMAND "${Python3_EXECUTABLE}"
                    "${CMAKE_CURRENT_SOURCE_DIR}/PQSeal/tests/integration.py" "$<TARGET_FILE:pqseal_cli>")
                set_tests_properties(pqseal_integration PROPERTIES TIMEOUT 180)
            endif()
        endif()
        install(TARGETS pqseal_static pqseal_cli ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
        if(TARGET pqseal_shared)
            install(TARGETS pqseal_shared RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
                LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
        endif()
        install(FILES PQSeal/include/pqseal.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
    endif()
endif()

install(TARGETS gm7_static ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
if(TARGET gm7_shared)
    install(TARGETS gm7_shared RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()
install(DIRECTORY include/gmssl DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY lib_math_security/lib_math/include/ lib_math_security/lib_security/include/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY src include kernel tests cmake lib_math_security PQSeal
    DESTINATION ${CMAKE_INSTALL_DATADIR}/gm7/source
    PATTERN ".git" EXCLUDE PATTERN ".deps" EXCLUDE
    PATTERN "build*" EXCLUDE PATTERN "__pycache__" EXCLUDE)
install(FILES CMakeLists.txt Kbuild Makefile
    DESTINATION ${CMAKE_INSTALL_DATADIR}/gm7/source)
install(PROGRAMS build-windows.cmd build-windows-kernel.cmd build-linux.sh
    scripts/audit-symbols.ps1 scripts/audit-linux.sh
    DESTINATION ${CMAKE_INSTALL_DATADIR}/gm7/source)
