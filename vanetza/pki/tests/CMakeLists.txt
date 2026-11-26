include(UseGTest)
set(_pki_test_libraries pki security_test)
if(VANETZA_WITH_OPENSSL)
    # reference implementation of the ECIES recipient side, see openssl_ecdh.hpp
    list(APPEND _pki_test_libraries OpenSSL::Crypto)
endif()

configure_gtest_directory(
    COMPILE_DEFINITIONS OPENSSL_API_COMPAT=0x10101000L WORK_DIR="${CMAKE_CURRENT_BINARY_DIR}"
    LINK_LIBRARIES ${_pki_test_libraries})

add_gtest(AuthorityResponse authority_response.cpp)
add_gtest(AuthorizationRequest authorization_request.cpp)
add_gtest(CertificateRevocationList certificate_revocation_list.cpp)
add_gtest(CertificateTrustList certificate_trust_list.cpp)
add_gtest(EnrolmentRequest enrolment_request.cpp)
add_gtest(PkiError error.cpp)
add_gtest(RequestHash request_hash.cpp)
add_gtest(SignedBuilder signed_builder.cpp)

# tests of filesystem storages, available with the persistence feature only
if(VANETZA_WITH_PERSISTENCE)
    add_gtest(CertificateFilesystemStorage certificate_filesystem_storage.cpp)
    add_gtest(CrlFilesystemStore crl_store.cpp)
    add_gtest(StationConfigurationFilesystem station_config_filesystem.cpp)
endif()
