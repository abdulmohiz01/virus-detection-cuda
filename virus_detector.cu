// virus_detector.cu
// If compiling with NVCC use CUDA; otherwise provide a lightweight CPU fallback
#if defined(__CUDACC__)
#include <cuda_runtime.h>
#endif

// Try to include standard headers where available; otherwise provide minimal
// fallback prototypes so editor/IntelliSense doesn't mark missing includes as errors.
#if defined(__has_include)
#  if __has_include(<stdio.h>)
#    include <stdio.h>
#  else
    typedef unsigned long size_t;
    typedef struct FILE FILE;
    extern "C" FILE* fopen(const char*, const char*);
    extern "C" int fclose(FILE*);
    extern "C" int fseek(FILE*, int, int);
    extern "C" long ftell(FILE*);
    extern "C" size_t fread(void*, size_t, size_t, FILE*);
    extern "C" int printf(const char*, ...);
#    ifndef SEEK_SET
#      define SEEK_SET 0
#    endif
#    ifndef SEEK_END
#      define SEEK_END 2
#    endif
#    ifndef NULL
#      define NULL 0
#    endif
#  endif
#  if __has_include(<string.h>)
#    include <string.h>
#  else
    extern "C" char* strstr(const char*, const char*);
    extern "C" size_t strlen(const char*);
    extern "C" void* memset(void*, int, size_t);
    extern "C" char* strncpy(char*, const char*, size_t);
#  endif
#  if __has_include(<stdlib.h>)
#    include <stdlib.h>
#  else
    extern "C" void* malloc(size_t);
    extern "C" void free(void*);
#  endif
#else
#  include <stdio.h>
#  include <string.h>
#  include <stdlib.h>
#endif

#define BLOCK_SIZE 256
#define MAX_PATTERN_LENGTH 64

// Virus signature patterns (simplified)
// When not compiling with CUDA, provide host equivalents
#if defined(__CUDACC__)
__constant__ char d_patterns[10][MAX_PATTERN_LENGTH];
__constant__ int d_pattern_lengths[10];
#else
static char d_patterns[10][MAX_PATTERN_LENGTH];
static int d_pattern_lengths[10];
#endif

// CUDA kernel for pattern matching
#if defined(__CUDACC__)
__global__ void detectVirusPatterns(char* file_data, int file_size, 
                                     int* detection_results, int num_patterns) {
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    int stride = blockDim.x * gridDim.x;

    for (int pos = tid; pos < file_size; pos += stride) {
        for (int p = 0; p < num_patterns; p++) {
            int pattern_len = d_pattern_lengths[p];
            if (pos + pattern_len <= file_size) {
                bool match = true;
                for (int i = 0; i < pattern_len; i++) {
                    if (file_data[pos + i] != d_patterns[p][i]) {
                        match = false;
                        break;
                    }
                }
                if (match) {
                    atomicAdd(&detection_results[p], 1);
                }
            }
        }
    }
}
}
#endif // __CUDACC__

// Host function to initialize and run detection
extern "C" int scanFile(const char* filename, int rank) {
#if !defined(__CUDACC__)
    // CPU fallback when CUDA is not available (editor/build friendliness)
    const char* patterns[] = {
        "MALWARE_SIG_001",
        "TROJAN_PATTERN",
        "VIRUS_HEADER_X",
        "EXPLOIT_CODE",
        "BACKDOOR_KEY"
    };
    int num_patterns = 5;

    FILE* file = fopen(filename, "rb");
    if (!file) {
        printf("[Rank %d] Error opening file %s\n", rank, filename);
        return 0;
    }

    fseek(file, 0, SEEK_END);
    long tmp_size = ftell(file);
    if (tmp_size < 0) { fclose(file); return 0; }
    size_t file_size = (size_t)tmp_size;
    fseek(file, 0, SEEK_SET);

    char* buf = (char*)malloc(file_size + 1);
    if (!buf) { fclose(file); return 0; }
    size_t r = fread(buf, 1, file_size, file);
    buf[r] = '\0';
    fclose(file);

    int detections = 0;
    for (int i = 0; i < num_patterns; ++i) {
        const char* p = patterns[i];
        const char* pos = buf;
        while ((pos = strstr(pos, p)) != NULL) {
            detections++;
            pos += 1;
        }
    }

    free(buf);
    printf("[Rank %d] Scanned %s: %d threats detected\n", rank, filename, detections);
    return detections;
#else
    FILE* file = fopen(filename, "rb");
    if (!file) {
        printf("[Rank %d] Error opening file %s\n", rank, filename);
        return 0;
    }

    // Get file size
    fseek(file, 0, SEEK_END);
    long tmp_size = ftell(file);
    if (tmp_size < 0) {
        printf("[Rank %d] ftell failed\n", rank);
        fclose(file);
        return 0;
    }
    int file_size = (int)tmp_size;
    fseek(file, 0, SEEK_SET);

    // Read file
    char* h_file_data = nullptr;
    if (file_size > 0) {
        h_file_data = (char*)malloc((size_t)file_size);
        if (!h_file_data) {
            printf("[Rank %d] malloc failed\n", rank);
            fclose(file);
            return 0;
        }
        size_t read = fread(h_file_data, 1, (size_t)file_size, file);
        if (read != (size_t)file_size) {
            printf("[Rank %d] fread short read (%zu != %d)\n", rank, read, file_size);
            free(h_file_data);
            fclose(file);
            return 0;
        }
    }
    fclose(file);

    // Define virus patterns (example patterns)
    const char* patterns[] = {
        "MALWARE_SIG_001",
        "TROJAN_PATTERN",
        "VIRUS_HEADER_X",
        "EXPLOIT_CODE",
        "BACKDOOR_KEY"
    };
    int num_patterns = 5;
    int pattern_lengths[10] = {0};
    char h_patterns[10][MAX_PATTERN_LENGTH];
    memset(h_patterns, 0, sizeof(h_patterns));

    for (int i = 0; i < num_patterns; i++) {
        pattern_lengths[i] = (int)strlen(patterns[i]);
        // copy into fixed-width host buffer
        strncpy(h_patterns[i], patterns[i], MAX_PATTERN_LENGTH - 1);
    }

    // Copy patterns and lengths to constant memory
    cudaMemcpyToSymbol(d_patterns, h_patterns, sizeof(h_patterns));
    cudaMemcpyToSymbol(d_pattern_lengths, pattern_lengths, num_patterns * sizeof(int));

    // Allocate device memory
    char* d_file_data = nullptr;
    int* d_results = nullptr;
    int* h_results = (int*)calloc(num_patterns, sizeof(int));

    if (file_size > 0) {
        if (cudaMalloc(&d_file_data, (size_t)file_size) != cudaSuccess) {
            printf("[Rank %d] cudaMalloc failed for file data\n", rank);
            free(h_file_data);
            free(h_results);
            return 0;
        }

        if (cudaMemcpy(d_file_data, h_file_data, (size_t)file_size, cudaMemcpyHostToDevice) != cudaSuccess) {
            printf("[Rank %d] cudaMemcpy H2D failed\n", rank);
            cudaFree(d_file_data);
            free(h_file_data);
            free(h_results);
            return 0;
        }
    }

    if (cudaMalloc(&d_results, num_patterns * sizeof(int)) != cudaSuccess) {
        printf("[Rank %d] cudaMalloc failed for results\n", rank);
        if (d_file_data) cudaFree(d_file_data);
        free(h_file_data);
        free(h_results);
        return 0;
    }

    cudaMemset(d_results, 0, num_patterns * sizeof(int));

    // Launch kernel
    if (file_size > 0) {
        int num_blocks = (file_size + BLOCK_SIZE - 1) / BLOCK_SIZE;
        if (num_blocks < 1) num_blocks = 1;
        detectVirusPatterns<<<num_blocks, BLOCK_SIZE>>>(d_file_data, file_size,
                                                          d_results, num_patterns);

        cudaError_t err = cudaGetLastError();
        if (err != cudaSuccess) {
            printf("[Rank %d] Kernel launch failed: %s\n", rank, cudaGetErrorString(err));
        }
    } else {
        // nothing to scan
    }

    cudaError_t err = cudaGetLastError();
    if (err != cudaSuccess) {
        printf("[Rank %d] Kernel launch failed: %s\n", rank, cudaGetErrorString(err));
    }

    // Copy results back (if d_results allocated)
    if (d_results) {
        cudaMemcpy(h_results, d_results, num_patterns * sizeof(int), cudaMemcpyDeviceToHost);
    }

    // Count detections
    int total_detections = 0;
    for (int i = 0; i < num_patterns; i++) {
        total_detections += h_results[i];
    }

    printf("[Rank %d] Scanned %s: %d threats detected\n", 
           rank, filename, total_detections);

    // Cleanup
    if (h_file_data) free(h_file_data);
    if (h_results) free(h_results);
    if (d_file_data) cudaFree(d_file_data);
    if (d_results) cudaFree(d_results);

    return total_detections;
#endif // __CUDACC__
}