cmake_minimum_required(VERSION 3.16)
project(x64dis VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(X64DIS_SANITIZE "Build with AddressSanitizer and UBSan" OFF)
option(X64DIS_BUILD_TOOLS "Build the x64dis command-line tool" ${PROJECT_IS_TOP_LEVEL})
option(X64DIS_BUILD_TESTS "Build the unit tests" ${PROJECT_IS_TOP_LEVEL})

if(NOT CMAKE_BUILD_TYPE AND PROJECT_IS_TOP_LEVEL)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_library(x64dis
  src/decoder.cpp
  src/format.cpp
  src/registers.cpp
  src/elf.cpp
  src/cfg.cpp)
add_library(x64dis::x64dis ALIAS x64dis)
target_include_directories(x64dis PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>)
target_compile_options(x64dis PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion)

if(X64DIS_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
  target_compile_options(x64dis PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(x64dis PUBLIC -fsanitize=address,undefined)
endif()

if(X64DIS_BUILD_TOOLS)
  add_executable(x64dis-cli tools/main.cpp)
  set_target_properties(x64dis-cli PROPERTIES OUTPUT_NAME x64dis)
  target_link_libraries(x64dis-cli PRIVATE x64dis)
  install(TARGETS x64dis-cli RUNTIME DESTINATION bin)
endif()

if(X64DIS_BUILD_TESTS)
  enable_testing()
  add_executable(x64dis-tests tests/test_main.cpp tests/test_decoder.cpp tests/test_cfg.cpp)
  target_link_libraries(x64dis-tests PRIVATE x64dis)
  add_test(NAME x64dis-tests COMMAND x64dis-tests)
endif()

install(TARGETS x64dis ARCHIVE DESTINATION lib)
install(DIRECTORY include/ DESTINATION include)
