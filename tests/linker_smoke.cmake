file(MAKE_DIRECTORY "${WORK_DIR}")

foreach(object IN ITEMS link_start link_helper link_exit)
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
