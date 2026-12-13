cmake_minimum_required(VERSION 3.16)
project(x64dis VERSION 1.1.0 LANGUAGES CXX)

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
  src/image.cpp
  src/pe.cpp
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
  add_executable(x64dis-tests tests/test_main.cpp tests/test_decoder.cpp tests/test_cfg.cpp tests/test_pe.cpp)
  target_link_libraries(x64dis-tests PRIVATE x64dis)
  # Windows PE fixtures, built with MinGW-w64 when it is installed
  find_program(MINGW_CC x86_64-w64-mingw32-gcc)
  find_program(MINGW_STRIP x86_64-w64-mingw32-strip)
  if(MINGW_CC AND MINGW_STRIP)
    set(PE_DIR ${CMAKE_CURRENT_BINARY_DIR}/pe)
    add_custom_command(
      OUTPUT ${PE_DIR}/dispatch.exe ${PE_DIR}/dispatch-stripped.exe
      COMMAND ${CMAKE_COMMAND} -E make_directory ${PE_DIR}
      COMMAND ${MINGW_CC} -O2 -o ${PE_DIR}/dispatch.exe ${CMAKE_CURRENT_SOURCE_DIR}/examples/dispatch.c
      COMMAND ${CMAKE_COMMAND} -E copy ${PE_DIR}/dispatch.exe ${PE_DIR}/dispatch-stripped.exe
      COMMAND ${MINGW_STRIP} ${PE_DIR}/dispatch-stripped.exe
      DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/examples/dispatch.c)
    add_custom_target(pe-fixtures DEPENDS ${PE_DIR}/dispatch.exe ${PE_DIR}/dispatch-stripped.exe)
    add_dependencies(x64dis-tests pe-fixtures)
    target_compile_definitions(x64dis-tests PRIVATE X64DIS_PE_FIXTURES="${PE_DIR}")
  else()
    message(STATUS "x64dis: MinGW-w64 not found, PE tests disabled")
  endif()
  add_test(NAME x64dis-tests COMMAND x64dis-tests)
endif()

install(TARGETS x64dis ARCHIVE DESTINATION lib)
install(DIRECTORY include/ DESTINATION include)
