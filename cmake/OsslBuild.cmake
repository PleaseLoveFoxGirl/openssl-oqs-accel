# Run one OpenSSL make target. Failures are fatal and are never hidden by
# silently removing requested algorithms or changing the configuration.
foreach(_v OSSL_BUILD_DIR OSSL_MAKE)
  if(NOT DEFINED ${_v} OR "${${_v}}" STREQUAL "")
    message(FATAL_ERROR "OsslBuild: required variable ${_v} is not set")
  endif()
endforeach()

# The normal build carries the complete configuration definitions. The test
# target omits OSSL_PERL and therefore runs only the already-built test target.
if(DEFINED OSSL_PERL)
  include("${OSSL_SOURCE_DIR}/cmake/OsslConfigure.cmake")
endif()

separate_arguments(_make_args NATIVE_COMMAND "${OSSL_MAKE_ARGS}")
set(_target_args)
if(DEFINED OSSL_MAKE_TARGET AND NOT OSSL_MAKE_TARGET STREQUAL "")
  list(APPEND _target_args "${OSSL_MAKE_TARGET}")
endif()
if(NOT DEFINED OSSL_LOG OR OSSL_LOG STREQUAL "")
  set(OSSL_LOG "${OSSL_BUILD_DIR}/openssl-build.log")
endif()

set(_combined_log "")
set(_reconfigure_retries 0)
while(1)
  execute_process(
    COMMAND "${OSSL_MAKE}" ${_make_args} ${_target_args}
    WORKING_DIRECTORY "${OSSL_BUILD_DIR}"
    RESULT_VARIABLE _rc
    OUTPUT_VARIABLE _out
    ERROR_VARIABLE  _err)
  string(APPEND _combined_log "${_out}\n${_err}")
  file(WRITE "${OSSL_LOG}" "${_combined_log}")

  if(_rc EQUAL 0)
    break()
  endif()

  # OpenSSL intentionally exits after regenerating configdata.pm/makefile.
  # Retry only that explicit protocol, with a hard bound; all other errors
  # retain their original exit status and fail immediately.
  if(_reconfigure_retries LESS 2
     AND "${_out}\n${_err}" MATCHES "Please run the same make command again")
    math(EXPR _reconfigure_retries "${_reconfigure_retries} + 1")
    if(EXISTS "${OSSL_BUILD_DIR}/configdata.pm")
      file(TOUCH "${OSSL_BUILD_DIR}/configdata.pm")
    endif()
    foreach(_makefile makefile Makefile)
      if(EXISTS "${OSSL_BUILD_DIR}/${_makefile}")
        file(TOUCH "${OSSL_BUILD_DIR}/${_makefile}")
      endif()
    endforeach()
    message(STATUS "OsslBuild: retrying after OpenSSL reconfiguration")
  else()
    message(FATAL_ERROR "OsslBuild: make failed (${_rc}), see ${OSSL_LOG}")
  endif()
endwhile()

# Only an actual reconfiguration needs timestamp normalization: NMAKE otherwise
# re-enters configdata.pm because `configdata.pm -r` does not refresh it.
# Doing this after every ordinary target would make all generated dependency
# files older than the makefile and force a full dependency scan next time.
if(_reconfigure_retries GREATER 0)
  if(EXISTS "${OSSL_BUILD_DIR}/configdata.pm")
    file(TOUCH "${OSSL_BUILD_DIR}/configdata.pm")
  endif()
  foreach(_makefile makefile Makefile)
    if(EXISTS "${OSSL_BUILD_DIR}/${_makefile}")
      file(TOUCH "${OSSL_BUILD_DIR}/${_makefile}")
    endif()
  endforeach()
endif()
message(STATUS "OsslBuild: succeeded; log: ${OSSL_LOG}")
