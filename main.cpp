// main.cpp
#include <mpi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>
#include <string>
#include <filesystem>

extern "C" int scanFile(const char* filename, int rank);

int main(int argc, char** argv) {
    MPI_Init(&argc, &argv);

    int rank, size;
    MPI_Comm_rank(MPI_COMM_WORLD, &rank);
    MPI_Comm_size(MPI_COMM_WORLD, &size);

    // Master process distributes files
    if (rank == 0) {
        printf("=== CUDA-MPI Virus Scanner Started ===\n");
        printf("Using %d MPI processes\n\n", size);
    }

    // Directory to scan (from command line or default)
    const char* scan_dir = (argc > 1) ? argv[1] : "./test_files";

    std::vector<std::string> files;
    
    // Master reads directory using std::filesystem (portable)
    if (rank == 0) {
        try {
            for (const auto &entry : std::filesystem::directory_iterator(scan_dir)) {
                if (entry.is_regular_file()) {
                    files.push_back(entry.path().string());
                }
            }
        } catch (const std::exception &e) {
            printf("[Master] Could not open directory %s: %s\n", scan_dir, e.what());
        }
        printf("Found %zu files to scan\n\n", files.size());
    }

    // Broadcast number of files
    int num_files = files.size();
    MPI_Bcast(&num_files, 1, MPI_INT, 0, MPI_COMM_WORLD);

    // Distribute file paths
    int files_per_process = (num_files + size - 1) / size;
    int start_idx = rank * files_per_process;
    int end_idx = (start_idx + files_per_process < num_files) ? 
                   start_idx + files_per_process : num_files;

    int local_detections = 0;

    // Each process scans its assigned files
    for (int i = start_idx; i < end_idx; i++) {
        char filename[256];
        if (rank == 0) {
            strcpy(filename, files[i].c_str());
        }
        
        // Broadcast filename to all processes
        MPI_Bcast(filename, 256, MPI_CHAR, 0, MPI_COMM_WORLD);
        
        if (i >= start_idx && i < end_idx) {
            int detections = scanFile(filename, rank);
            if (detections > 0) {
                local_detections += detections;
            }
        }
    }

    // Gather results
    int total_detections = 0;
    MPI_Reduce(&local_detections, &total_detections, 1, MPI_INT, 
               MPI_SUM, 0, MPI_COMM_WORLD);

    if (rank == 0) {
        printf("\n=== Scan Complete ===\n");
        printf("Total threats detected: %d\n", total_detections);
    }

    MPI_Finalize();
    return 0;
}