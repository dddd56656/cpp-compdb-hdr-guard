cmake_minimum_required(VERSION 3.20)

project(cpp_compdb_hdr_guard
  VERSION 0.1.0
  DESCRIPTION "Offline C++20 compile_commands.json, ABI/flag, and #include graph security/hygiene auditor"
  LANGUAGES CXX
)

option(CHG_BUILD_TESTS "Build unit and CLI smoke tests" ON)
option(CHG_ENABLE_SANITIZERS "Enable ASan and UBSan on GCC/Clang" OFF)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(chg_core STATIC
  src/json.cpp
  src/types.cpp
  src/lexer.cpp
  src/compdb.cpp
  src/graph.cpp
  src/auditor.cpp
  src/report.cpp
)

target_include_directories(chg_core PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

function(chg_apply_warnings target_name)
  if(MSVC)
    target_compile_options(${target_name} PRIVATE /W4 /permissive- /utf-8 /EHsc)
  else()
    target_compile_options(${target_name} PRIVATE -Wall -Wextra -Wpedantic -Werror)
    if(CHG_ENABLE_SANITIZERS)
      target_compile_options(${target_name} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer -g)
      target_link_options(${target_name} PRIVATE -fsanitize=address,undefined)
    endif()
  endif()
endfunction()

chg_apply_warnings(chg_core)

add_executable(chg
  src/main.cpp
)
target_link_libraries(chg PRIVATE chg_core)
chg_apply_warnings(chg)

if(CHG_BUILD_TESTS)
  enable_testing()

  add_executable(chg_unit_tests
    tests/unit_tests.cpp
  )
  target_link_libraries(chg_unit_tests PRIVATE chg_core)
  chg_apply_warnings(chg_unit_tests)

  add_test(NAME chg_unit_tests COMMAND chg_unit_tests)

  add_executable(chg_cli_smoke
    tests/cli_smoke.cpp
  )
  target_link_libraries(chg_cli_smoke PRIVATE chg_core)
  target_compile_definitions(chg_cli_smoke PRIVATE
    CHG_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
    CHG_CLI_BIN="$<TARGET_FILE:chg>"
  )
  chg_apply_warnings(chg_cli_smoke)

  add_test(NAME chg_cli_smoke COMMAND chg_cli_smoke)
endif()
