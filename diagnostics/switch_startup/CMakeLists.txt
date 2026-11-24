cmake_minimum_required(VERSION 3.20)
project(psychonauts_startup C)
set(ROOT "${CMAKE_CURRENT_LIST_DIR}/../..")
set(GENERATED "${CMAKE_BINARY_DIR}/generated" CACHE PATH "Prepared SH2-generated functions")
set(SH2 "${ROOT}/references/sh2-nx")
set(RUNTIME "${SH2}/third_party/xboxrecomp/templates/runtime")
file(GLOB GAME_SOURCES "${GENERATED}/*.c")
add_executable(psychonauts_startup main.c platform.c clock.c
  "${ROOT}/runtime/guest/sh2_calls_host.c" ${GAME_SOURCES})
target_include_directories(psychonauts_startup PRIVATE "${GENERATED}" "${RUNTIME}"
  "${ROOT}/tests/recomp" "${ROOT}/runtime/guest" "${CMAKE_CURRENT_LIST_DIR}" "${SH2}/src/runtime")
target_compile_features(psychonauts_startup PRIVATE c_std_11)
target_compile_definitions(psychonauts_startup PRIVATE SH2_STARTUP_DIAGNOSTIC RECOMP_ABI_CHECK _GNU_SOURCE "$<$<COMPILE_LANGUAGE:C>:exit=startup_abort>")
target_compile_options(psychonauts_startup PRIVATE -O2 -fwrapv -fno-strict-aliasing
  "$<$<COMPILE_LANGUAGE:C>:-Werror=implicit-function-declaration;-include;${CMAKE_CURRENT_LIST_DIR}/startup_platform.h>")
if(NINTENDO_SWITCH)
target_link_libraries(psychonauts_startup PRIVATE nx m)
nx_generate_nacp(psychonauts-startup.nacp NAME "Psychonauts-NX CRT Memory"
  AUTHOR "Psychonauts-NX" VERSION "0.2.1")
nx_create_nro(psychonauts_startup OUTPUT psychonauts-startup-memory.nro
  NACP psychonauts-startup.nacp NOICON)
else()
  target_link_libraries(psychonauts_startup PRIVATE pthread m)
endif()
