include(UseGTest)

set(_pki_test_libraries pki_library)
if(VANETZA_WITH_OPENSSL)
    # reference implementation of the ECIES recipient side, see openssl_ecdh.hpp
    list(APPEND _pki_test_libraries OpenSSL::Crypto)
endif()

configure_gtest_directory(
    INCLUDE_DIRECTORIES ${CMAKE_CURRENT_SOURCE_DIR}/..
    COMPILE_DEFINITIONS OPENSSL_API_COMPAT=0x10101000L WORK_DIR="${CMAKE_CURRENT_BINARY_DIR}"
    LINK_LIBRARIES ${_pki_test_libraries})
add_gtest(CanonicalKey canonical_key.cpp)
add_gtest(CertificateFilesystemStorage certificate_filesystem_storage.cpp)
add_gtest(CertificateRevocationList certificate_revocation_list.cpp)
add_gtest(CertificateTrustList certificate_trust_list.cpp)
add_gtest(CredentialFilesystemStorage credential_filesystem_storage.cpp)
add_gtest(CrlFilesystemStore crl_store.cpp)
add_gtest(AtRequest at_request.cpp)
add_gtest(AtResponse at_response.cpp)
add_gtest(EaRequest ea_request.cpp)
add_gtest(EaResponse ea_response.cpp)
add_gtest(PkiEcies ecies.cpp)
add_gtest(PkiHexString hexstring.cpp)
add_gtest(Http http.cpp)
add_gtest(PkiTime time.cpp)
add_gtest(ScopedKeyPair scoped_key_pair.cpp)
add_gtest(SignedBuilder signed_builder.cpp)
add_gtest(StationConfigurationFilesystem station_config_filesystem.cpp)
add_gtest(PruneCommand prune_command.cpp)
add_gtest(ResponseCodes response_codes.cpp)