include(UseGTest)
# persistence headers require file system support of C++17
configure_gtest_directory(LINK_LIBRARIES security security_test COMPILE_FEATURES cxx_std_17
    COMPILE_DEFINITIONS WORK_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_gtest(PersistenceCertificate certificate.cpp)
add_gtest(PersistenceError error.cpp)
add_gtest(PersistenceFile file.cpp)
add_gtest(PersistenceFilesystemCredentialStorage filesystem_credential_storage.cpp)
add_gtest(PersistenceKeyReference key_reference.cpp)
add_gtest(PersistencePrivateKey private_key.cpp)
add_gtest(PersistencePublicKey public_key.cpp)
