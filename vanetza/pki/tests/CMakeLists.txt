include(UseGTest)
configure_gtest_directory(
    COMPILE_DEFINITIONS WORK_DIR="${CMAKE_CURRENT_BINARY_DIR}"
    LINK_LIBRARIES pki security_test)

add_gtest(CertificateRevocationList certificate_revocation_list.cpp)
add_gtest(CertificateTrustList certificate_trust_list.cpp)
add_gtest(RequestHash request_hash.cpp)

# tests of filesystem storages, available with the persistence feature only
if(VANETZA_WITH_PERSISTENCE)
    add_gtest(CertificateFilesystemStorage certificate_filesystem_storage.cpp)
    add_gtest(CredentialFilesystemStorage credential_filesystem_storage.cpp)
    add_gtest(CrlFilesystemStore crl_store.cpp)
    add_gtest(StationConfigurationFilesystem station_config_filesystem.cpp)
endif()
