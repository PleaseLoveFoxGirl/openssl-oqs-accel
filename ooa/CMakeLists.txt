cmake_minimum_required(VERSION 3.23)
project(OOA VERSION 1.0.0 LANGUAGES C)

option(OOA_BUILD_TESTS "Build OOA known-answer and robustness tests" ${PROJECT_IS_TOP_LEVEL})
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)

file(GLOB OOA_MLKEM_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/ooa_mlkem*.c")
list(FILTER OOA_MLKEM_SOURCES EXCLUDE REGEX "ooa_mlkem_config\\.h$")
list(FILTER OOA_MLKEM_SOURCES EXCLUDE REGEX "_debug\\.c$")
set(OOA_SOURCES
    src/ooa.c src/ooa_selftest.c src/ooa_platform.c src/ooa_platform_user.c
    src/ooa_fips202.c src/ooa_keccak.c ${OOA_MLKEM_SOURCES})
set(OOA_XKCP_DIR "${CMAKE_CURRENT_SOURCE_DIR}/xkcp")

function(ooa_configure target)
    target_include_directories(${target} PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
        "${CMAKE_CURRENT_SOURCE_DIR}/mlkem/512"
        "${CMAKE_CURRENT_SOURCE_DIR}/mlkem/768"
        "${CMAKE_CURRENT_SOURCE_DIR}/mlkem/1024"
        "${OOA_XKCP_DIR}")
    target_compile_definitions(${target} PRIVATE MLK_CONFIG_FILE="ooa_mlkem_config.h")
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /WX /guard:cf /sdl /utf-8)
        target_link_options(${target} PRIVATE /guard:cf /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Werror -fvisibility=hidden)
        target_link_options(${target} PRIVATE -Wl,--exclude-libs,ALL)
    endif()
    set_target_properties(${target} PROPERTIES
        ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/artifacts"
        LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/artifacts"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/artifacts")
endfunction()

add_library(ooa_static STATIC ${OOA_SOURCES})
ooa_configure(ooa_static)
set_target_properties(ooa_static PROPERTIES OUTPUT_NAME ooa_static)
add_library(OOA::static ALIAS ooa_static)
if(WIN32)
    target_link_libraries(ooa_static PUBLIC bcrypt)
endif()

add_library(ooa_shared SHARED ${OOA_SOURCES})
ooa_configure(ooa_shared)
target_compile_definitions(ooa_shared PRIVATE OOA_BUILD_DLL)
set_target_properties(ooa_shared PROPERTIES
    OUTPUT_NAME ooa PREFIX "" ARCHIVE_OUTPUT_NAME ooa_import)
if(WIN32)
    target_sources(ooa_shared PRIVATE src/ooa.def)
else()
    target_link_options(ooa_shared PRIVATE -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/ooa.map)
endif()
add_library(OOA::shared ALIAS ooa_shared)
if(WIN32)
    target_link_libraries(ooa_shared PRIVATE bcrypt)
endif()

if(OOA_BUILD_TESTS)
    enable_testing()
    foreach(linkage static dll)
        if(linkage STREQUAL dll)
            set(ooa_test_lib ooa_shared)
        else()
            set(ooa_test_lib ooa_static)
        endif()
        add_executable(ooa_test_${linkage} tests/ooa_test.c)
        ooa_configure(ooa_test_${linkage})
        target_include_directories(ooa_test_${linkage} PRIVATE include src)
        target_link_libraries(ooa_test_${linkage} PRIVATE ${ooa_test_lib})
        if(linkage STREQUAL dll)
            target_compile_definitions(ooa_test_${linkage} PRIVATE OOA_USE_DLL)
        endif()
        if(WIN32)
            target_link_libraries(ooa_test_${linkage} PRIVATE bcrypt)
            if(MSVC)
                target_link_options(ooa_test_${linkage} PRIVATE /HIGHENTROPYVA)
            endif()
        endif()
        add_test(NAME ooa_${linkage} COMMAND ooa_test_${linkage})
    endforeach()
endif()

install(TARGETS ooa_static ooa_shared
    ARCHIVE DESTINATION lib LIBRARY DESTINATION lib RUNTIME DESTINATION bin)
install(DIRECTORY include/ DESTINATION include)
