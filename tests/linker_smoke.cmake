file(MAKE_DIRECTORY "${WORK_DIR}")

foreach(object IN ITEMS link_start link_helper link_exit common_start common_helper
                       comdat_start comdat_first comdat_second got_start got_value)
    execute_process(
        COMMAND "${ASSEMBLER}" --64 -o "${WORK_DIR}/${object}.o"
                "${SOURCE_DIR}/tests/${object}.s"
        RESULT_VARIABLE result
        ERROR_VARIABLE error
    )
    if(NOT result EQUAL 0)
        message(FATAL_ERROR "Assembler failed for ${object}.s: ${error}")
    endif()
endforeach()

file(COPY_FILE "${WORK_DIR}/link_helper.o"
     "${WORK_DIR}/long_archive_member_helper_object.o")

execute_process(
    COMMAND "${ARCHIVER}" rcs "${WORK_DIR}/libhelper.a"
            "${WORK_DIR}/link_exit.o" "${WORK_DIR}/long_archive_member_helper_object.o"
    RESULT_VARIABLE result
    ERROR_VARIABLE error
)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "Archiver failed: ${error}")
endif()

execute_process(
    COMMAND "${ARCHIVER}" crsT "${WORK_DIR}/libhelper-thin.a"
            "${WORK_DIR}/link_exit.o" "${WORK_DIR}/long_archive_member_helper_object.o"
    RESULT_VARIABLE result
    ERROR_VARIABLE error
)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "Thin archiver failed: ${error}")
endif()

execute_process(
    COMMAND "${ARCHIVER}" rcs "${WORK_DIR}/libexit.a" "${WORK_DIR}/link_exit.o"
    RESULT_VARIABLE result
    ERROR_VARIABLE error
)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "Archiver failed for libexit.a: ${error}")
endif()
execute_process(
    COMMAND "${ARCHIVER}" rcs "${WORK_DIR}/libfunction.a"
            "${WORK_DIR}/long_archive_member_helper_object.o"
    RESULT_VARIABLE result
    ERROR_VARIABLE error
)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "Archiver failed for libfunction.a: ${error}")
endif()

execute_process(
    COMMAND "${FOLD}" -o "${WORK_DIR}/linked"
            "${WORK_DIR}/link_start.o" "${WORK_DIR}/libhelper.a"
    RESULT_VARIABLE result
    ERROR_VARIABLE error
)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "fold failed to link test objects: ${error}")
endif()

execute_process(
    COMMAND "${WORK_DIR}/linked"
    RESULT_VARIABLE result
    OUTPUT_VARIABLE output
    ERROR_VARIABLE error
)
if(NOT result EQUAL 0 OR NOT output STREQUAL "hello\n")
    message(FATAL_ERROR "Linked program failed: exit=${result}, output='${output}', error='${error}'")
endif()

execute_process(
    COMMAND "${FOLD}" -o "${WORK_DIR}/linked-thin"
            "${WORK_DIR}/link_start.o" "${WORK_DIR}/libhelper-thin.a"
    RESULT_VARIABLE result
    ERROR_VARIABLE error
)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "fold failed to link thin archive: ${error}")
endif()
execute_process(
    COMMAND "${WORK_DIR}/linked-thin"
    RESULT_VARIABLE result
    OUTPUT_VARIABLE output
    ERROR_VARIABLE error
)
if(NOT result EQUAL 0 OR NOT output STREQUAL "hello\n")
    message(FATAL_ERROR "Thin-archive executable failed: exit=${result}, output='${output}', error='${error}'")
endif()

execute_process(
    COMMAND "${FOLD}" -o "${WORK_DIR}/without-group"
            "${WORK_DIR}/link_start.o" "${WORK_DIR}/libexit.a"
            "${WORK_DIR}/libfunction.a"
    RESULT_VARIABLE result
)
if(result EQUAL 0)
    message(FATAL_ERROR "Archives linked without a group despite their reverse dependency")
endif()

execute_process(
    COMMAND "${FOLD}" -o "${WORK_DIR}/with-group"
            "${WORK_DIR}/link_start.o" --start-group
            "${WORK_DIR}/libexit.a" "${WORK_DIR}/libfunction.a" --end-group
    RESULT_VARIABLE result
    ERROR_VARIABLE error
)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "fold failed to rescan an archive group: ${error}")
endif()
execute_process(
    COMMAND "${WORK_DIR}/with-group"
    RESULT_VARIABLE result
    OUTPUT_VARIABLE output
    ERROR_VARIABLE error
)
if(NOT result EQUAL 0 OR NOT output STREQUAL "hello\n")
    message(FATAL_ERROR "Archive-group executable failed: exit=${result}, output='${output}', error='${error}'")
endif()

file(WRITE "${WORK_DIR}/linker.ld"
    "/* basic script directives */\nENTRY(secondary_entry)\nINPUT(${WORK_DIR}/link_start.o)\nGROUP(${WORK_DIR}/libexit.a ${WORK_DIR}/libfunction.a)\n")
execute_process(
    COMMAND "${FOLD}" -T "${WORK_DIR}/linker.ld" -o "${WORK_DIR}/script-linked"
    RESULT_VARIABLE result
    ERROR_VARIABLE error
)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "fold failed to read linker script: ${error}")
endif()
execute_process(
    COMMAND "${WORK_DIR}/script-linked"
    RESULT_VARIABLE result
)
if(NOT result EQUAL 23)
    message(FATAL_ERROR "Linker-script entry returned ${result}, expected 23")
endif()

execute_process(
    COMMAND "${FOLD}" --entry=secondary_entry -o "${WORK_DIR}/custom-entry"
            "${WORK_DIR}/link_start.o" "${WORK_DIR}/libhelper.a"
    RESULT_VARIABLE result
    ERROR_VARIABLE error
)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "fold failed to link with a custom entry: ${error}")
endif()

execute_process(
    COMMAND "${WORK_DIR}/custom-entry"
    RESULT_VARIABLE result
)
if(NOT result EQUAL 23)
    message(FATAL_ERROR "Custom entry returned ${result}, expected 23")
endif()

execute_process(
    COMMAND "${FOLD}" -o "${WORK_DIR}/common-symbols"
            "${WORK_DIR}/common_start.o" "${WORK_DIR}/common_helper.o"
    RESULT_VARIABLE result
    ERROR_VARIABLE error
)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "fold failed to link common symbols: ${error}")
endif()
execute_process(COMMAND "${WORK_DIR}/common-symbols" RESULT_VARIABLE result)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "Common-symbol executable returned ${result}, expected 0")
endif()

execute_process(
    COMMAND "${FOLD}" -o "${WORK_DIR}/comdat"
            "${WORK_DIR}/comdat_start.o" "${WORK_DIR}/comdat_first.o"
            "${WORK_DIR}/comdat_second.o"
    RESULT_VARIABLE result
    ERROR_VARIABLE error
)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "fold failed to deduplicate COMDAT groups: ${error}")
endif()
execute_process(COMMAND "${WORK_DIR}/comdat" RESULT_VARIABLE result)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "COMDAT executable returned ${result}, expected first group (0)")
endif()

execute_process(
    COMMAND "${FOLD}" -o "${WORK_DIR}/got-relaxed"
            "${WORK_DIR}/got_start.o" "${WORK_DIR}/got_value.o"
    RESULT_VARIABLE result
    ERROR_VARIABLE error
)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "fold failed to relax GOTPCRELX relocation: ${error}")
endif()
execute_process(COMMAND "${WORK_DIR}/got-relaxed" RESULT_VARIABLE result)
if(NOT result EQUAL 42)
    message(FATAL_ERROR "GOTPCRELX executable returned ${result}, expected 42")
endif()
