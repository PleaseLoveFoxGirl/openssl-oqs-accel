include_guard(GLOBAL)
include(ExternalProject)

option(OSSL_WITH_OQS_PROVIDER "Build the bundled oqs-provider against this OpenSSL" ON)
option(OSSL_WITH_OOA "Build the hardened portable OOA libraries" ON)

if(OSSL_WITH_OOA)
  add_subdirectory("${OSSL_SOURCE_DIR}/ooa" "${CMAKE_BINARY_DIR}/ooa")
  add_dependencies(openssl-all ooa_static ooa_shared)
endif()

if(OSSL_WITH_OQS_PROVIDER)
  if(NOT OSSL_WITH_OQS)
    message(FATAL_ERROR "OSSL_WITH_OQS_PROVIDER requires OSSL_WITH_OQS=ON")
  endif()
  if(MSVC)
    set(_oqsprov_ssl "${OSSL_INSTALL_DIR}/lib/libssl.lib")
    set(_oqsprov_crypto "${OSSL_INSTALL_DIR}/lib/libcrypto.lib")
  elseif(OSSL_BUILD_SHARED)
    set(_oqsprov_ssl "${OSSL_INSTALL_DIR}/lib/libssl${CMAKE_SHARED_LIBRARY_SUFFIX}")
    set(_oqsprov_crypto "${OSSL_INSTALL_DIR}/lib/libcrypto${CMAKE_SHARED_LIBRARY_SUFFIX}")
  else()
    set(_oqsprov_ssl "${OSSL_INSTALL_DIR}/lib/libssl${CMAKE_STATIC_LIBRARY_SUFFIX}")
    set(_oqsprov_crypto "${OSSL_INSTALL_DIR}/lib/libcrypto${CMAKE_STATIC_LIBRARY_SUFFIX}")
  endif()
  ExternalProject_Add(oqs-provider
    SOURCE_DIR "${OSSL_SOURCE_DIR}/oqs-provider"
    DOWNLOAD_COMMAND ""
    UPDATE_COMMAND ""
    PATCH_COMMAND ""
    DEPENDS ossl-openssl ossl-liboqs
    LIST_SEPARATOR "|"
    CMAKE_ARGS
      -DCMAKE_BUILD_TYPE=$<CONFIG>
      -DCMAKE_INSTALL_PREFIX=${OSSL_INSTALL_DIR}
      -DCMAKE_PREFIX_PATH=${OSSL_DEP_PREFIX}|${OSSL_INSTALL_DIR}
      -DBUILD_SHARED_LIBS=OFF
      -DBUILD_TESTING=OFF
      -DOQS_PROVIDER_BUILD_STATIC=OFF
      -DOQS_KEM_ENCODERS=ON
      -DOPENSSL_ROOT_DIR=${OSSL_INSTALL_DIR}
      -DOPENSSL_INCLUDE_DIR=${OSSL_INSTALL_DIR}/include
      -DOPENSSL_SSL_LIBRARY=${_oqsprov_ssl}
      -DOPENSSL_CRYPTO_LIBRARY=${_oqsprov_crypto}
      -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded$<$<CONFIG:Debug>:Debug>$<$<NOT:$<BOOL:${OSSL_STATIC_MSVC_RUNTIME}>>:DLL>
    BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR> --config $<CONFIG> --parallel ${OSSL_JOBS}
    INSTALL_COMMAND ${CMAKE_COMMAND} --install <BINARY_DIR> --config $<CONFIG>
    BUILD_ALWAYS TRUE
    INSTALL_ALWAYS TRUE
    LOG_CONFIGURE TRUE LOG_BUILD TRUE LOG_INSTALL TRUE)
  add_dependencies(openssl-all oqs-provider)
endif()
