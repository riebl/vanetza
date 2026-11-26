set(CXX_SOURCES
    asn1.cpp
    authority_response.cpp
    authorization_request.cpp
    certificate_revocation_list.cpp
    certificate_trust_list.cpp
    enrolment_request.cpp
    error.cpp
    request_hash.cpp
    response_codes.cpp
    signed_builder.cpp
)
add_vanetza_component(pki ${CXX_SOURCES})
target_link_libraries(pki PUBLIC asn1 asn1_security_r2 common security)

# filesystem storages and reading trust material from files rely on the persistence feature
if(VANETZA_WITH_PERSISTENCE)
    set_property(TARGET pki APPEND PROPERTY SOURCES
        certificate_filesystem_storage.cpp
        crl_store.cpp
        station_config_filesystem.cpp
        trust_list_filesystem_storage.cpp)
    target_compile_definitions(pki PUBLIC VANETZA_PKI_WITH_PERSISTENCE)
    target_compile_features(pki PUBLIC cxx_std_17)
endif()

add_test_subdirectory(tests)
