cmake_minimum_required(VERSION 3.20)
project(psychonauts_switch_smoke C)
if(NOT NINTENDO_SWITCH)
  message(FATAL_ERROR "Use the installed devkitPro Switch.cmake toolchain")
endif()
set(GENERATED "${CMAKE_BINARY_DIR}/generated")
set(RUNTIME "${CMAKE_CURRENT_LIST_DIR}/../../references/sh2-nx/third_party/xboxrecomp/templates/runtime")
add_executable(psychonauts_smoke main.c
  "${GENERATED}/function-006aef20.c" "${GENERATED}/function-006aee30.c"
  "${GENERATED}/globals.c" "${GENERATED}/dispatch.c")
target_include_directories(psychonauts_smoke PRIVATE "${GENERATED}" "${RUNTIME}")
target_compile_features(psychonauts_smoke PRIVATE c_std_11)
target_compile_options(psychonauts_smoke PRIVATE -O2 -fwrapv -fno-strict-aliasing
  -Werror=implicit-function-declaration)
target_compile_definitions(psychonauts_smoke PRIVATE RECOMP_ABI_CHECK)
target_link_libraries(psychonauts_smoke PRIVATE nx m)
nx_generate_nacp(psychonauts-smoke.nacp NAME "Psychonauts-NX CPU Test"
  AUTHOR "Psychonauts-NX" VERSION "0.1.0")
nx_create_nro(psychonauts_smoke OUTPUT psychonauts-nx.nro
  NACP psychonauts-smoke.nacp NOICON)
