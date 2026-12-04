include(UseGTest)
configure_gtest_directory(LINK_LIBRARIES common)

add_gtest(Dependency dependency.cpp)
add_gtest(Factory factory.cpp)
add_gtest(Injected injected.cpp)
add_gtest(Registry registry.cpp)
