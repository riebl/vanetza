find_package(Boost REQUIRED)
# HTTPS requires TLS support by OpenSSL, plain HTTP works without
find_package(OpenSSL COMPONENTS SSL)
find_package(Threads)

include(FetchContent)
find_package(CLI11 2.6 QUIET)
if(NOT CLI11_FOUND)
    set(CLI11_PRECOMPILED ON CACHE BOOL "Build CLI11 as a compiled library" FORCE)
    FetchContent_Declare(CLI11
        GIT_REPOSITORY https://github.com/CLIUtils/CLI11.git
        GIT_TAG v2.6.2
        GIT_SHALLOW TRUE)
    FetchContent_MakeAvailable(CLI11)
endif()

add_library(pki_library STATIC
    at_request.cpp
    at_response.cpp
    authorization.cpp
    ctl_listing.cpp
    config.cpp
    dc_command.cpp
    distribution_centre.cpp
    ea_request.cpp
    ea_response.cpp
    encrypted_data.cpp
    http.cpp
    canonical_key.cpp
    key_command.cpp
    prune_command.cpp
    psid_ssp.cpp
    response_codes.cpp
    signed_builder.cpp
    time.cpp
    xdg.cpp
)
target_link_libraries(pki_library PUBLIC
    Boost::headers
    CLI11::CLI11
    asn1 asn1_security_r2 common pki security)
if(TARGET OpenSSL::SSL)
    target_link_libraries(pki_library PRIVATE OpenSSL::SSL)
    target_compile_definitions(pki_library PRIVATE VANETZA_PKI_WITH_TLS=1)
else()
    message(STATUS "PKI tool without TLS support: HTTPS is unavailable")
endif()
target_compile_features(pki_library PUBLIC cxx_std_17)

add_executable(pki_cli
    cpoc.cpp
    enrolment.cpp
    main.cpp
    printing.cpp
    station.cpp
)
target_link_libraries(pki_cli PUBLIC pki_library)
set_target_properties(pki_cli PROPERTIES OUTPUT_NAME pki INSTALL_RPATH $ORIGIN/../${CMAKE_INSTALL_LIBDIR})
install(TARGETS pki_cli DESTINATION ${CMAKE_INSTALL_BINDIR})

add_test_subdirectory(tests)
