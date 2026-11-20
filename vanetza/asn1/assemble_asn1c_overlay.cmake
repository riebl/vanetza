# Assemble base files with overlay files replacing or adding files.
function(assemble_asn1c_overlay)
    cmake_parse_arguments(ARG "" "BASE_DIRECTORY;OVERLAY_DIRECTORY;OUTPUT_DIRECTORY;SOURCE_FILE" "" ${ARGN})

    file(GLOB _base_files RELATIVE "${ARG_BASE_DIRECTORY}" CONFIGURE_DEPENDS "${ARG_BASE_DIRECTORY}/*.[ch]")
    file(GLOB _overlay_files RELATIVE "${ARG_OVERLAY_DIRECTORY}" CONFIGURE_DEPENDS "${ARG_OVERLAY_DIRECTORY}/*.[ch]")
    set(_files ${_base_files} ${_overlay_files})
    list(REMOVE_DUPLICATES _files)

    file(GLOB _stale_files RELATIVE "${ARG_OUTPUT_DIRECTORY}" "${ARG_OUTPUT_DIRECTORY}/*")
    list(REMOVE_ITEM _stale_files ${_files})
    foreach(_file IN LISTS _stale_files)
        file(REMOVE_RECURSE "${ARG_OUTPUT_DIRECTORY}/${_file}")
    endforeach()

    foreach(_file IN LISTS _files)
        # configure_file re-runs CMake when an input changes and keeps unchanged outputs untouched.
        if(_file IN_LIST _overlay_files)
            configure_file("${ARG_OVERLAY_DIRECTORY}/${_file}" "${ARG_OUTPUT_DIRECTORY}/${_file}" COPYONLY)
        else()
            configure_file("${ARG_BASE_DIRECTORY}/${_file}" "${ARG_OUTPUT_DIRECTORY}/${_file}" COPYONLY)
        endif()
    endforeach()

    set(_sources ${_files})
    list(FILTER _sources INCLUDE REGEX "\\.c$")
    list(SORT _sources)
    list(TRANSFORM _sources PREPEND "${ARG_OUTPUT_DIRECTORY}/")
    list(JOIN _sources "\n" _sources)
    file(WRITE "${ARG_SOURCE_FILE}" "# generated file\n${_sources}\n")
endfunction()
