include(UseGTest)
configure_gtest_directory(LINK_LIBRARIES common)

add_gtest(Registry registry.cpp)
