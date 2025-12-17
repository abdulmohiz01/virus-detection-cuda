cmake_minimum_required(VERSION 3.10)
project(cuda_virus_demo LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(virus_scanner main.cpp scan_stub.cpp)

# Optional: link MPI if available
find_package(MPI QUIET)
if(MPI_FOUND)
    target_link_libraries(virus_scanner PRIVATE MPI::MPI_CXX)
endif()
