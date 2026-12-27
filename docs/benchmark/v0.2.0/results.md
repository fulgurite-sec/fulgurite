# Function-boundary recovery

A function counts when its entry address is a true entry. Recall: true functions found. Precision: functions found that are true. Totals over all functions of the binaries each tool has a list for; a binary the tool failed on (timed out, crashed) counts, with nothing found.

## Recall and precision

| config | binaries | true functions | fulgurite recall | fulgurite precision | binja recall | binja precision | ghidra recall | ghidra precision | angr recall | angr precision | rizin recall | rizin precision |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **all** | 4154 | 1219006 | 99.46% | 99.79% | 97.70% | 91.90% | 63.47% | 98.09% | 98.52% | 72.30% | 57.17% | 97.18% |
| **M1 gate (gcc-O2, clang-O2)** | 308 | 56583 | 99.96% | 99.99% | 97.38% | 94.29% | 49.81% | 96.97% | 99.35% | 88.54% | 48.36% | 100.00% |
| aarch64-clang-O0 | 131 | 35857 | 100.00% | 100.00% | 99.62% | 98.15% | 91.56% | 100.00% | 100.00% | 95.98% | 97.64% | 97.20% |
| aarch64-clang-O2 | 131 | 23612 | 100.00% | 100.00% | 96.67% | 98.07% | 66.36% | 99.98% | 99.28% | 86.31% | 68.85% | 90.53% |
| clang-O0 | 154 | 40478 | 100.00% | 100.00% | 99.98% | 97.49% | 69.67% | 100.00% | 99.51% | 93.19% | 69.37% | 100.00% |
| clang-O1 | 154 | 27929 | 100.00% | 100.00% | 95.36% | 97.05% | 47.47% | 99.97% | 99.23% | 88.33% | 46.06% | 100.00% |
| clang-O2 | 154 | 27906 | 100.00% | 100.00% | 95.36% | 97.26% | 47.65% | 99.98% | 99.23% | 87.21% | 46.37% | 100.00% |
| clang-O2-cet | 154 | 27906 | 100.00% | 100.00% | 99.06% | 95.47% | 47.70% | 99.98% | 99.29% | 87.64% | 47.31% | 100.00% |
| clang-O2-lto | 154 | 11492 | 100.00% | 99.99% | 97.84% | 96.07% | 63.18% | 99.67% | 98.29% | 81.74% | 56.69% | 92.78% |
| clang-O2-m32 | 154 | 28306 | 100.00% | 99.46% | 98.99% | 93.63% | 51.20% | 97.88% | 99.30% | 76.93% | 48.67% | 53.02% |
| clang-O2-nopie | 154 | 28058 | 100.00% | 100.00% | 94.70% | 97.42% | 49.04% | 99.96% | 99.22% | 89.62% | 46.12% | 100.00% |
| clang-O2-nounwind | 154 | 27906 | 79.89% | 99.49% | 95.36% | 97.23% | 50.34% | 99.95% | 97.76% | 86.65% | 46.37% | 100.00% |
| clang-O2-static | 154 | 207570 | 99.93% | 99.92% | 96.98% | 89.64% | 57.24% | 97.39% | 98.99% | 57.18% | 53.34% | 99.89% |
| clang-O3 | 154 | 27813 | 100.00% | 100.00% | 95.28% | 97.58% | 47.31% | 99.99% | 99.22% | 86.57% | 46.21% | 100.00% |
| clang-Os | 154 | 29195 | 100.00% | 100.00% | 91.17% | 97.85% | 56.24% | 100.00% | 97.96% | 90.22% | 51.01% | 100.00% |
| clang-Oz | 154 | 31708 | 100.00% | 100.00% | 95.10% | 97.57% | 61.91% | 100.00% | 97.66% | 90.76% | 55.11% | 100.00% |
| gcc-O0 | 154 | 40087 | 100.00% | 100.00% | 99.99% | 96.83% | 88.39% | 100.00% | 99.62% | 94.89% | 68.76% | 100.00% |
| gcc-O0-m32 | 154 | 41178 | 100.00% | 99.63% | 99.99% | 96.79% | 87.94% | 99.58% | 97.25% | 74.99% | 69.22% | 99.47% |
| gcc-O1 | 154 | 30163 | 100.00% | 100.00% | 99.91% | 96.41% | 68.02% | 99.99% | 99.49% | 90.38% | 65.12% | 99.98% |
| gcc-O2 | 154 | 28677 | 99.93% | 99.98% | 99.34% | 91.67% | 51.92% | 94.43% | 99.46% | 89.86% | 50.29% | 100.00% |
| gcc-O2-lto | 154 | 12894 | 100.00% | 99.92% | 99.66% | 88.35% | 68.36% | 94.65% | 98.81% | 78.25% | 65.75% | 100.00% |
| gcc-O2-m32 | 154 | 29931 | 100.00% | 99.49% | 97.68% | 95.67% | 52.94% | 94.11% | 79.67% | 48.59% | 53.13% | 98.86% |
| gcc-O2-nocet | 154 | 28677 | 99.93% | 99.98% | 95.59% | 97.76% | 51.99% | 94.43% | 99.38% | 89.39% | 49.11% | 100.00% |
| gcc-O2-nopie | 154 | 28828 | 99.93% | 99.98% | 99.35% | 92.62% | 51.94% | 94.43% | 99.46% | 91.18% | 50.02% | 100.00% |
| gcc-O2-nounwind | 154 | 28677 | 98.60% | 99.88% | 99.34% | 91.67% | 56.21% | 94.73% | 99.09% | 88.41% | 50.29% | 100.00% |
| gcc-O2-sections | 154 | 18445 | 99.89% | 99.97% | 99.67% | 88.38% | 76.98% | 94.69% | 99.17% | 85.50% | 74.63% | 100.00% |
| gcc-O2-static | 154 | 208565 | 99.92% | 99.92% | 97.64% | 89.41% | 66.44% | 97.24% | 99.04% | 57.91% | 53.90% | 99.87% |
| gcc-O3 | 154 | 27941 | 100.00% | 99.94% | 99.27% | 89.97% | 49.20% | 92.92% | 99.44% | 89.41% | 47.72% | 99.99% |
| gcc-Os | 154 | 33081 | 99.93% | 100.00% | 99.88% | 96.99% | 60.35% | 100.00% | 98.94% | 95.40% | 56.80% | 100.00% |
| go-386 | 4 | 10400 | 100.00% | 99.99% | 97.77% | 95.47% | 64.38% | 97.45% | 99.92% | 91.71% | 99.96% | 98.14% |
| go-amd64 | 4 | 10116 | 100.00% | 99.99% | 97.81% | 60.97% | 100.00% | 98.97% | 99.75% | 89.74% | 99.20% | 98.25% |
| go-arm64 | 4 | 10099 | 100.00% | 100.00% | 96.31% | 87.57% | 100.00% | 98.77% | 100.00% | 68.88% | 99.21% | 85.57% |
| mingw32-O2 | 9 | 6679 | 97.07% | 81.75% | 99.43% | 90.82% | 73.27% | 99.63% | 88.53% | 79.84% | 69.17% | 99.76% |
| mingw64-O0 | 9 | 9415 | 99.94% | 99.59% | 100.00% | 93.48% | 99.54% | 99.78% | 99.79% | 93.52% | 80.52% | 99.72% |
| mingw64-O2 | 9 | 6614 | 99.91% | 98.98% | 100.00% | 92.76% | 99.03% | 99.23% | 98.25% | 86.34% | 68.64% | 99.76% |
| rust-O0 | 1 | 26244 | 100.00% | 100.00% | 99.84% | 65.98% | 88.40% | 99.66% | 99.77% | 62.86% | 33.35% | 94.91% |
| rust-O3 | 1 | 3940 | 100.00% | 100.00% | 93.76% | 77.41% | 69.90% | 99.85% | 99.67% | 36.99% | 73.20% | 85.88% |
| rust-O3-lto | 1 | 2619 | 100.00% | 100.00% | 90.23% | 76.60% | 63.38% | 99.58% | 99.58% | 27.40% | 71.25% | 62.35% |

## Fulgurite against binja, on the 4154 binaries binja has

"Of binja's": of the true functions binja found, how many Fulgurite found too.

| config | binaries | fulgurite recall | binja recall | of binja's | fulgurite precision | binja precision |
|---|--:|--:|--:|--:|--:|--:|
| **all** | 4154 | 99.46% | 97.70% | 99.54% | 99.79% | 91.90% |
| **M1 gate (gcc-O2, clang-O2)** | 308 | 99.96% | 97.38% | 99.96% | 99.99% | 94.29% |
| aarch64-clang-O0 | 131 | 100.00% | 99.62% | 100.00% | 100.00% | 98.15% |
| aarch64-clang-O2 | 131 | 100.00% | 96.67% | 100.00% | 100.00% | 98.07% |
| clang-O0 | 154 | 100.00% | 99.98% | 100.00% | 100.00% | 97.49% |
| clang-O1 | 154 | 100.00% | 95.36% | 100.00% | 100.00% | 97.05% |
| clang-O2 | 154 | 100.00% | 95.36% | 100.00% | 100.00% | 97.26% |
| clang-O2-cet | 154 | 100.00% | 99.06% | 100.00% | 100.00% | 95.47% |
| clang-O2-lto | 154 | 100.00% | 97.84% | 100.00% | 99.99% | 96.07% |
| clang-O2-m32 | 154 | 100.00% | 98.99% | 100.00% | 99.46% | 93.63% |
| clang-O2-nopie | 154 | 100.00% | 94.70% | 100.00% | 100.00% | 97.42% |
| clang-O2-nounwind | 154 | 79.89% | 95.36% | 83.08% | 99.49% | 97.23% |
| clang-O2-static | 154 | 99.93% | 96.98% | 99.92% | 99.92% | 89.64% |
| clang-O3 | 154 | 100.00% | 95.28% | 100.00% | 100.00% | 97.58% |
| clang-Os | 154 | 100.00% | 91.17% | 100.00% | 100.00% | 97.85% |
| clang-Oz | 154 | 100.00% | 95.10% | 100.00% | 100.00% | 97.57% |
| gcc-O0 | 154 | 100.00% | 99.99% | 100.00% | 100.00% | 96.83% |
| gcc-O0-m32 | 154 | 100.00% | 99.99% | 100.00% | 99.63% | 96.79% |
| gcc-O1 | 154 | 100.00% | 99.91% | 100.00% | 100.00% | 96.41% |
| gcc-O2 | 154 | 99.93% | 99.34% | 99.93% | 99.98% | 91.67% |
| gcc-O2-lto | 154 | 100.00% | 99.66% | 100.00% | 99.92% | 88.35% |
| gcc-O2-m32 | 154 | 100.00% | 97.68% | 100.00% | 99.49% | 95.67% |
| gcc-O2-nocet | 154 | 99.93% | 95.59% | 99.92% | 99.98% | 97.76% |
| gcc-O2-nopie | 154 | 99.93% | 99.35% | 99.93% | 99.98% | 92.62% |
| gcc-O2-nounwind | 154 | 98.60% | 99.34% | 98.69% | 99.88% | 91.67% |
| gcc-O2-sections | 154 | 99.89% | 99.67% | 99.89% | 99.97% | 88.38% |
| gcc-O2-static | 154 | 99.92% | 97.64% | 99.92% | 99.92% | 89.41% |
| gcc-O3 | 154 | 100.00% | 99.27% | 100.00% | 99.94% | 89.97% |
| gcc-Os | 154 | 99.93% | 99.88% | 99.93% | 100.00% | 96.99% |
| go-386 | 4 | 100.00% | 97.77% | 100.00% | 99.99% | 95.47% |
| go-amd64 | 4 | 100.00% | 97.81% | 100.00% | 99.99% | 60.97% |
| go-arm64 | 4 | 100.00% | 96.31% | 100.00% | 100.00% | 87.57% |
| mingw32-O2 | 9 | 97.07% | 99.43% | 97.24% | 81.75% | 90.82% |
| mingw64-O0 | 9 | 99.94% | 100.00% | 99.94% | 99.59% | 93.48% |
| mingw64-O2 | 9 | 99.91% | 100.00% | 99.91% | 98.98% | 92.76% |
| rust-O0 | 1 | 100.00% | 99.84% | 100.00% | 100.00% | 65.98% |
| rust-O3 | 1 | 100.00% | 93.76% | 100.00% | 100.00% | 77.41% |
| rust-O3-lto | 1 | 100.00% | 90.23% | 100.00% | 100.00% | 76.60% |

## Fulgurite against ghidra, on the 4154 binaries ghidra has

"Of ghidra's": of the true functions ghidra found, how many Fulgurite found too.

| config | binaries | fulgurite recall | ghidra recall | of ghidra's | fulgurite precision | ghidra precision |
|---|--:|--:|--:|--:|--:|--:|
| **all** | 4154 | 99.46% | 63.47% | 99.89% | 99.79% | 98.09% |
| **M1 gate (gcc-O2, clang-O2)** | 308 | 99.96% | 49.81% | 99.93% | 99.99% | 96.97% |
| aarch64-clang-O0 | 131 | 100.00% | 91.56% | 100.00% | 100.00% | 100.00% |
| aarch64-clang-O2 | 131 | 100.00% | 66.36% | 100.00% | 100.00% | 99.98% |
| clang-O0 | 154 | 100.00% | 69.67% | 100.00% | 100.00% | 100.00% |
| clang-O1 | 154 | 100.00% | 47.47% | 100.00% | 100.00% | 99.97% |
| clang-O2 | 154 | 100.00% | 47.65% | 100.00% | 100.00% | 99.98% |
| clang-O2-cet | 154 | 100.00% | 47.70% | 100.00% | 100.00% | 99.98% |
| clang-O2-lto | 154 | 100.00% | 63.18% | 100.00% | 99.99% | 99.67% |
| clang-O2-m32 | 154 | 100.00% | 51.20% | 100.00% | 99.46% | 97.88% |
| clang-O2-nopie | 154 | 100.00% | 49.04% | 100.00% | 100.00% | 99.96% |
| clang-O2-nounwind | 154 | 79.89% | 50.34% | 98.64% | 99.49% | 99.95% |
| clang-O2-static | 154 | 99.93% | 57.24% | 99.87% | 99.92% | 97.39% |
| clang-O3 | 154 | 100.00% | 47.31% | 100.00% | 100.00% | 99.99% |
| clang-Os | 154 | 100.00% | 56.24% | 100.00% | 100.00% | 100.00% |
| clang-Oz | 154 | 100.00% | 61.91% | 99.99% | 100.00% | 100.00% |
| gcc-O0 | 154 | 100.00% | 88.39% | 100.00% | 100.00% | 100.00% |
| gcc-O0-m32 | 154 | 100.00% | 87.94% | 100.00% | 99.63% | 99.58% |
| gcc-O1 | 154 | 100.00% | 68.02% | 100.00% | 100.00% | 99.99% |
| gcc-O2 | 154 | 99.93% | 51.92% | 99.86% | 99.98% | 94.43% |
| gcc-O2-lto | 154 | 100.00% | 68.36% | 100.00% | 99.92% | 94.65% |
| gcc-O2-m32 | 154 | 100.00% | 52.94% | 100.00% | 99.49% | 94.11% |
| gcc-O2-nocet | 154 | 99.93% | 51.99% | 99.86% | 99.98% | 94.43% |
| gcc-O2-nopie | 154 | 99.93% | 51.94% | 99.86% | 99.98% | 94.43% |
| gcc-O2-nounwind | 154 | 98.60% | 56.21% | 98.73% | 99.88% | 94.73% |
| gcc-O2-sections | 154 | 99.89% | 76.98% | 99.85% | 99.97% | 94.69% |
| gcc-O2-static | 154 | 99.92% | 66.44% | 99.88% | 99.92% | 97.24% |
| gcc-O3 | 154 | 100.00% | 49.20% | 100.00% | 99.94% | 92.92% |
| gcc-Os | 154 | 99.93% | 60.35% | 99.89% | 100.00% | 100.00% |
| go-386 | 4 | 100.00% | 64.38% | 100.00% | 99.99% | 97.45% |
| go-amd64 | 4 | 100.00% | 100.00% | 100.00% | 99.99% | 98.97% |
| go-arm64 | 4 | 100.00% | 100.00% | 100.00% | 100.00% | 98.77% |
| mingw32-O2 | 9 | 97.07% | 73.27% | 99.47% | 81.75% | 99.63% |
| mingw64-O0 | 9 | 99.94% | 99.54% | 100.00% | 99.59% | 99.78% |
| mingw64-O2 | 9 | 99.91% | 99.03% | 100.00% | 98.98% | 99.23% |
| rust-O0 | 1 | 100.00% | 88.40% | 100.00% | 100.00% | 99.66% |
| rust-O3 | 1 | 100.00% | 69.90% | 100.00% | 100.00% | 99.85% |
| rust-O3-lto | 1 | 100.00% | 63.38% | 100.00% | 100.00% | 99.58% |

## Fulgurite against angr, on the 4154 binaries angr has

"Of angr's": of the true functions angr found, how many Fulgurite found too.

| config | binaries | fulgurite recall | angr recall | of angr's | fulgurite precision | angr precision |
|---|--:|--:|--:|--:|--:|--:|
| **all** | 4154 | 99.46% | 98.52% | 99.50% | 99.79% | 72.30% |
| **M1 gate (gcc-O2, clang-O2)** | 308 | 99.96% | 99.35% | 99.96% | 99.99% | 88.54% |
| aarch64-clang-O0 | 131 | 100.00% | 100.00% | 100.00% | 100.00% | 95.98% |
| aarch64-clang-O2 | 131 | 100.00% | 99.28% | 100.00% | 100.00% | 86.31% |
| clang-O0 | 154 | 100.00% | 99.51% | 100.00% | 100.00% | 93.19% |
| clang-O1 | 154 | 100.00% | 99.23% | 100.00% | 100.00% | 88.33% |
| clang-O2 | 154 | 100.00% | 99.23% | 100.00% | 100.00% | 87.21% |
| clang-O2-cet | 154 | 100.00% | 99.29% | 100.00% | 100.00% | 87.64% |
| clang-O2-lto | 154 | 100.00% | 98.29% | 100.00% | 99.99% | 81.74% |
| clang-O2-m32 | 154 | 100.00% | 99.30% | 100.00% | 99.46% | 76.93% |
| clang-O2-nopie | 154 | 100.00% | 99.22% | 100.00% | 100.00% | 89.62% |
| clang-O2-nounwind | 154 | 79.89% | 97.76% | 80.27% | 99.49% | 86.65% |
| clang-O2-static | 154 | 99.93% | 98.99% | 100.00% | 99.92% | 57.18% |
| clang-O3 | 154 | 100.00% | 99.22% | 100.00% | 100.00% | 86.57% |
| clang-Os | 154 | 100.00% | 97.96% | 100.00% | 100.00% | 90.22% |
| clang-Oz | 154 | 100.00% | 97.66% | 100.00% | 100.00% | 90.76% |
| gcc-O0 | 154 | 100.00% | 99.62% | 100.00% | 100.00% | 94.89% |
| gcc-O0-m32 | 154 | 100.00% | 97.25% | 100.00% | 99.63% | 74.99% |
| gcc-O1 | 154 | 100.00% | 99.49% | 100.00% | 100.00% | 90.38% |
| gcc-O2 | 154 | 99.93% | 99.46% | 99.93% | 99.98% | 89.86% |
| gcc-O2-lto | 154 | 100.00% | 98.81% | 100.00% | 99.92% | 78.25% |
| gcc-O2-m32 | 154 | 100.00% | 79.67% | 100.00% | 99.49% | 48.59% |
| gcc-O2-nocet | 154 | 99.93% | 99.38% | 100.00% | 99.98% | 89.39% |
| gcc-O2-nopie | 154 | 99.93% | 99.46% | 99.93% | 99.98% | 91.18% |
| gcc-O2-nounwind | 154 | 98.60% | 99.09% | 98.74% | 99.88% | 88.41% |
| gcc-O2-sections | 154 | 99.89% | 99.17% | 99.89% | 99.97% | 85.50% |
| gcc-O2-static | 154 | 99.92% | 99.04% | 100.00% | 99.92% | 57.91% |
| gcc-O3 | 154 | 100.00% | 99.44% | 100.00% | 99.94% | 89.41% |
| gcc-Os | 154 | 99.93% | 98.94% | 99.93% | 100.00% | 95.40% |
| go-386 | 4 | 100.00% | 99.92% | 100.00% | 99.99% | 91.71% |
| go-amd64 | 4 | 100.00% | 99.75% | 100.00% | 99.99% | 89.74% |
| go-arm64 | 4 | 100.00% | 100.00% | 100.00% | 100.00% | 68.88% |
| mingw32-O2 | 9 | 97.07% | 88.53% | 97.36% | 81.75% | 79.84% |
| mingw64-O0 | 9 | 99.94% | 99.79% | 99.94% | 99.59% | 93.52% |
| mingw64-O2 | 9 | 99.91% | 98.25% | 99.91% | 98.98% | 86.34% |
| rust-O0 | 1 | 100.00% | 99.77% | 100.00% | 100.00% | 62.86% |
| rust-O3 | 1 | 100.00% | 99.67% | 100.00% | 100.00% | 36.99% |
| rust-O3-lto | 1 | 100.00% | 99.58% | 100.00% | 100.00% | 27.40% |

## Fulgurite against rizin, on the 4154 binaries rizin has

"Of rizin's": of the true functions rizin found, how many Fulgurite found too.

| config | binaries | fulgurite recall | rizin recall | of rizin's | fulgurite precision | rizin precision |
|---|--:|--:|--:|--:|--:|--:|
| **all** | 4154 | 99.46% | 57.17% | 99.96% | 99.79% | 97.18% |
| **M1 gate (gcc-O2, clang-O2)** | 308 | 99.96% | 48.36% | 100.00% | 99.99% | 100.00% |
| aarch64-clang-O0 | 131 | 100.00% | 97.64% | 100.00% | 100.00% | 97.20% |
| aarch64-clang-O2 | 131 | 100.00% | 68.85% | 100.00% | 100.00% | 90.53% |
| clang-O0 | 154 | 100.00% | 69.37% | 100.00% | 100.00% | 100.00% |
| clang-O1 | 154 | 100.00% | 46.06% | 100.00% | 100.00% | 100.00% |
| clang-O2 | 154 | 100.00% | 46.37% | 100.00% | 100.00% | 100.00% |
| clang-O2-cet | 154 | 100.00% | 47.31% | 100.00% | 100.00% | 100.00% |
| clang-O2-lto | 154 | 100.00% | 56.69% | 100.00% | 99.99% | 92.78% |
| clang-O2-m32 | 154 | 100.00% | 48.67% | 100.00% | 99.46% | 53.02% |
| clang-O2-nopie | 154 | 100.00% | 46.12% | 100.00% | 100.00% | 100.00% |
| clang-O2-nounwind | 154 | 79.89% | 46.37% | 98.61% | 99.49% | 100.00% |
| clang-O2-static | 154 | 99.93% | 53.34% | 100.00% | 99.92% | 99.89% |
| clang-O3 | 154 | 100.00% | 46.21% | 100.00% | 100.00% | 100.00% |
| clang-Os | 154 | 100.00% | 51.01% | 100.00% | 100.00% | 100.00% |
| clang-Oz | 154 | 100.00% | 55.11% | 100.00% | 100.00% | 100.00% |
| gcc-O0 | 154 | 100.00% | 68.76% | 100.00% | 100.00% | 100.00% |
| gcc-O0-m32 | 154 | 100.00% | 69.22% | 100.00% | 99.63% | 99.47% |
| gcc-O1 | 154 | 100.00% | 65.12% | 100.00% | 100.00% | 99.98% |
| gcc-O2 | 154 | 99.93% | 50.29% | 100.00% | 99.98% | 100.00% |
| gcc-O2-lto | 154 | 100.00% | 65.75% | 100.00% | 99.92% | 100.00% |
| gcc-O2-m32 | 154 | 100.00% | 53.13% | 100.00% | 99.49% | 98.86% |
| gcc-O2-nocet | 154 | 99.93% | 49.11% | 100.00% | 99.98% | 100.00% |
| gcc-O2-nopie | 154 | 99.93% | 50.02% | 100.00% | 99.98% | 100.00% |
| gcc-O2-nounwind | 154 | 98.60% | 50.29% | 99.55% | 99.88% | 100.00% |
| gcc-O2-sections | 154 | 99.89% | 74.63% | 100.00% | 99.97% | 100.00% |
| gcc-O2-static | 154 | 99.92% | 53.90% | 100.00% | 99.92% | 99.87% |
| gcc-O3 | 154 | 100.00% | 47.72% | 100.00% | 99.94% | 99.99% |
| gcc-Os | 154 | 99.93% | 56.80% | 99.99% | 100.00% | 100.00% |
| go-386 | 4 | 100.00% | 99.96% | 100.00% | 99.99% | 98.14% |
| go-amd64 | 4 | 100.00% | 99.20% | 100.00% | 99.99% | 98.25% |
| go-arm64 | 4 | 100.00% | 99.21% | 100.00% | 100.00% | 85.57% |
| mingw32-O2 | 9 | 97.07% | 69.17% | 99.76% | 81.75% | 99.76% |
| mingw64-O0 | 9 | 99.94% | 80.52% | 99.95% | 99.59% | 99.72% |
| mingw64-O2 | 9 | 99.91% | 68.64% | 99.91% | 98.98% | 99.76% |
| rust-O0 | 1 | 100.00% | 33.35% | 100.00% | 100.00% | 94.91% |
| rust-O3 | 1 | 100.00% | 73.20% | 100.00% | 100.00% | 85.88% |
| rust-O3-lto | 1 | 100.00% | 71.25% | 100.00% | 100.00% | 62.35% |

## Most functions missed by Fulgurite

| binary | true | missed | first missed |
|---|--:|--:|---|
| clang-O2-nounwind/groff-post-grohtml | 611 | 186 | _Z4stopv, _ZN5filesC2Ev, _ZN5files8get_fileEv, _ZN5files13start_of_listEv |
| clang-O2-nounwind/groff-troff | 1741 | 176 | _ZN6object13add_referenceEv, _ZN6object16remove_referenceEv, _ZN13vertical_sizeC1E6vunitsS0_, _ZN4trapC2E6symbol6vunitsPS_ |
| clang-O2-nounwind/coreutils-expr | 279 | 118 | close_stdout_set_file_name, close_stdout_set_ignore_EPIPE, mp_get_memory_functions, mp_set_memory_functions |
| clang-O2-nounwind/sqlite-sqlite3 | 1816 | 111 | sqlite3MemTraceDeactivate, sqlite3PcacheTraceDeactivate, sqlite3_uint_init, sqlite3CompletionVtabInit |
| clang-O2-nounwind/coreutils-factor | 291 | 105 | close_stdout_set_file_name, close_stdout_set_ignore_EPIPE, mp_get_memory_functions, mp_set_memory_functions |
| mingw32-O2/sqlite-sqlite3.exe | 2113 | 93 | _WinMainCRTStartup, _expertNext, _sqlite3re_free, _intckParseCreateIndexFunc |
| clang-O2-nounwind/groff-grops | 375 | 85 | _Z7degreesd, _Z7radiansd, _ZN9ps_outputC2EP8_IO_FILEi, _ZN9ps_output8set_fileEP8_IO_FILE |
| clang-O2-nounwind/jq-jq | 625 | 74 | stack_get_pos, jq_get_error_cb, jv_number_has_literal, jv_is_integer |
| clang-O2-nounwind/groff-grodvi | 267 | 64 | _ZN11dvi_printer4out1Ei, _ZN11dvi_printer4out2Ei, _ZN11dvi_printer4out3Ei, _ZN11dvi_printer10out_stringEPKc |
| clang-O2-nounwind/groff-grotty | 263 | 64 | _ZN12schar_passocC1Ev, _ZN12schar_ptableD2Ev, _ZN21schar_ptable_iteratorC2EP12schar_ptable, _ZN21schar_ptable_iterator4nextEPPKcPPa |
| clang-O2-nounwind/groff-tbl | 292 | 64 | _ZN7optionsC1Ev, _ZN14entry_modifierD2Ev, _ZN18input_entry_formatD2Ev, _Z28free_input_entry_format_listP18input_entry_format |
| clang-O2-nounwind/groff-grolj4 | 247 | 63 | _ZN11lj4_printer9hpgl_initEv, _ZN8IntArrayD1Ev, _ZN9StringBufD1Ev, _ZN9StringBuf5resetEv |
| clang-O2-nounwind/coreutils-sort | 232 | 60 | struct_month_cmp, proctab_hasher, close_stdout_set_file_name, close_stdout_set_ignore_EPIPE |
| clang-O2-nounwind/groff-grolbp | 255 | 60 | _ZN8IntArrayD1Ev, _ZN9StringBufD1Ev, _ZN9StringBuf5resetEv, _Z21color_from_Df_commandi |
| clang-O2-nounwind/groff-pic | 493 | 59 | _ZN12place_passocC2Ev, _Z15ordinal_postfixi, _Z16object_type_name11object_type, _ZN11char_passocC1Ev |
| clang-O2-nounwind/groff-groff | 206 | 58 | _ZN16possible_command8set_nameEPKcS1_, _Z5usageP8_IO_FILE, _ZN16possible_command8get_nameEv, _Z9xbasenamePKc |
| clang-O2-nounwind/coreutils-dir | 286 | 56 | c_isalpha, c_isascii, c_isblank, c_iscntrl |
| clang-O2-nounwind/coreutils-ls | 286 | 56 | c_isalpha, c_isascii, c_isblank, c_iscntrl |
| clang-O2-nounwind/coreutils-vdir | 286 | 56 | c_isalpha, c_isascii, c_isblank, c_iscntrl |
| clang-O2-nounwind/coreutils-df | 178 | 54 | devlist_hash, devlist_compare, c_isalnum, c_isalpha |
| clang-O2-nounwind/coreutils-ginstall | 245 | 54 | process_dir, make_ancestor, src_info_init, chown_failure_ok |
| clang-O2-nounwind/zlib-minigzip | 134 | 54 | adler32_combine, adler32_combine64, get_crc_table, crc32_combine_gen64 |
| clang-O2-nounwind/coreutils-mv | 264 | 52 | src_info_init, chown_failure_ok, restore_default_fscreatecon_or_die, find_backup_file_name |
| clang-O2-nounwind/groff-grn | 180 | 52 | _Z6DBInitv, _Z9HGSetFontii, _Z10HGSetBrushi, _Z2crv |
| clang-O2-nounwind/findutils-find | 490 | 49 | launch, get_new_pred, insert_exec_ok, insert_path_check |

## angr errors

- gcc-O0-m32/findutils-find: angr raised AngrExitError: Cannot execute following jumpkind Ijk_MapFail
- gcc-O0-m32/findutils-locate: angr raised AngrExitError: Cannot execute following jumpkind Ijk_MapFail

Fulgurite analysis time: 930.2 s in total (all binaries, one thread each).
