find_package(OpenSSL REQUIRED)

file(GLOB chatterbox_cpp_HEADER_LIST CONFIGURE_DEPENDS "${chatterbox_cpp_SOURCE_DIR}/include/chatterbox/*.hpp")
file(GLOB chatterbox_cpp_SOURCE_LIST CONFIGURE_DEPENDS "${chatterbox_cpp_SOURCE_DIR}/src/chatterbox/*.cpp")

add_library(chatterbox_Lib ${chatterbox_cpp_SOURCE_LIST} ${chatterbox_cpp_HEADER_LIST})
target_include_directories(chatterbox_Lib PUBLIC ../include ${OpenSSL_INCLUDE_DIRS})
target_compile_features(chatterbox_Lib PUBLIC cxx_std_20)
target_link_libraries(chatterbox_Lib PUBLIC OpenSSL::Crypto)

add_executable(demo main.cpp)
target_include_directories(demo PUBLIC ../include)
target_compile_features(demo PUBLIC cxx_std_20)
target_link_libraries(demo PRIVATE chatterbox_Lib)

source_group(
  TREE "${PROJECT_SOURCE_DIR}/include"
  PREFIX "Header Files"
  FILES ${chatterbox_cpp_HEADER_LIST})
