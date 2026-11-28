cmake_minimum_required(VERSION 3.10)
project(vaultkeep CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
  pkg_check_modules(OPENSSL openssl)
endif()

add_executable(vaultkeep
  src/main.cpp
  src/crypto.cpp
  src/vault.cpp
  src/kdf.cpp
)

target_include_directories(vaultkeep PRIVATE src)

if(OPENSSL_FOUND)
  target_compile_definitions(vaultkeep PRIVATE VAULTKEEP_HAVE_OPENSSL=1)
  target_include_directories(vaultkeep PRIVATE ${OPENSSL_INCLUDE_DIRS})
  target_link_libraries(vaultkeep PRIVATE ${OPENSSL_LIBRARIES})
  target_link_directories(vaultkeep PRIVATE ${OPENSSL_LIBRARY_DIRS})
else()
  message(WARNING "OpenSSL not found; building with demo-only fallback cipher (NOT production crypto)")
endif()
