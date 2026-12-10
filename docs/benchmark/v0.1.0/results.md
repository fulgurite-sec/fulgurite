# Function-boundary recovery

A function counts when its entry address is a true entry. Recall: true functions found. Precision: functions found that are true. Totals over all functions of the binaries each tool has a list for; a binary the tool failed on (timed out, crashed) counts, with nothing found.

## Recall and precision

| config | binaries | true functions | fulgurite recall | fulgurite precision | binja recall | binja precision | ghidra recall | ghidra precision | angr recall | angr precision | rizin recall | rizin precision |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **all** | 4154 | 1217498 | 98.17% | 99.09% | 97.69% | 91.94% | 63.42% | 98.09% | 98.52% | 72.33% | 57.20% | 97.30% |
| **M1 gate (gcc-O2, clang-O2)** | 308 | 56583 | 99.96% | 99.99% | 97.38% | 94.30% | 49.81% | 96.97% | 99.35% | 88.54% | 48.36% | 100.00% |
| aarch64-clang-O0 | 131 | 35857 | 99.63% | 98.90% | 99.62% | 98.15% | 91.56% | 100.00% | 100.00% | 95.98% | 97.64% | 97.20% |
| aarch64-clang-O2 | 131 | 23612 | 97.06% | 95.80% | 96.67% | 98.07% | 66.36% | 99.98% | 99.28% | 86.31% | 68.85% | 90.53% |
| clang-O0 | 154 | 40478 | 100.00% | 100.00% | 99.98% | 97.49% | 69.67% | 100.00% | 99.51% | 93.19% | 69.37% | 100.00% |
| clang-O1 | 154 | 27929 | 100.00% | 100.00% | 95.36% | 97.04% | 47.47% | 99.97% | 99.23% | 88.33% | 46.06% | 100.00% |
| clang-O2 | 154 | 27906 | 100.00% | 100.00% | 95.36% | 97.29% | 47.65% | 99.98% | 99.23% | 87.21% | 46.37% | 100.00% |
| clang-O2-cet | 154 | 27906 | 100.00% | 100.00% | 99.06% | 95.47% | 47.70% | 99.98% | 99.29% | 87.64% | 47.31% | 100.00% |
| clang-O2-lto | 154 | 11492 | 100.00% | 99.99% | 97.84% | 96.10% | 63.18% | 99.67% | 98.29% | 81.74% | 56.69% | 92.78% |
| clang-O2-m32 | 154 | 28306 | 100.00% | 99.46% | 98.98% | 93.63% | 51.20% | 97.88% | 99.30% | 76.93% | 48.67% | 53.02% |
| clang-O2-nopie | 154 | 28058 | 100.00% | 100.00% | 94.70% | 97.42% | 49.04% | 99.96% | 99.22% | 89.62% | 46.12% | 100.00% |
| clang-O2-nounwind | 154 | 27906 | 65.96% | 98.47% | 95.35% | 97.32% | 50.34% | 99.95% | 97.76% | 86.65% | 46.37% | 100.00% |
| clang-O2-static | 154 | 207570 | 99.93% | 99.92% | 96.97% | 89.63% | 57.24% | 97.39% | 98.99% | 57.18% | 53.34% | 99.89% |
| clang-O3 | 154 | 27813 | 100.00% | 100.00% | 95.28% | 97.59% | 47.31% | 99.99% | 99.22% | 86.57% | 46.21% | 100.00% |
| clang-Os | 154 | 29195 | 100.00% | 100.00% | 91.17% | 97.85% | 56.24% | 100.00% | 97.96% | 90.22% | 51.01% | 100.00% |
| clang-Oz | 154 | 31708 | 100.00% | 100.00% | 95.10% | 97.57% | 61.91% | 100.00% | 97.66% | 90.76% | 55.11% | 100.00% |
| gcc-O0 | 154 | 40087 | 100.00% | 100.00% | 99.99% | 96.83% | 88.39% | 100.00% | 99.62% | 94.89% | 68.76% | 100.00% |
| gcc-O0-m32 | 154 | 41178 | 100.00% | 99.63% | 99.99% | 96.79% | 87.94% | 99.58% | 97.25% | 74.99% | 69.22% | 99.47% |
| gcc-O1 | 154 | 30163 | 100.00% | 100.00% | 99.91% | 96.41% | 68.02% | 99.99% | 99.49% | 90.38% | 65.12% | 99.98% |
| gcc-O2 | 154 | 28677 | 99.93% | 99.98% | 99.34% | 91.67% | 51.92% | 94.43% | 99.46% | 89.86% | 50.29% | 100.00% |
| gcc-O2-lto | 154 | 12894 | 100.00% | 99.92% | 99.66% | 88.35% | 68.36% | 94.65% | 98.81% | 78.25% | 65.75% | 100.00% |
| gcc-O2-m32 | 154 | 29931 | 100.00% | 99.49% | 97.68% | 95.66% | 52.94% | 94.11% | 79.67% | 48.59% | 53.13% | 98.86% |
| gcc-O2-nocet | 154 | 28677 | 99.93% | 99.98% | 95.59% | 97.76% | 51.99% | 94.43% | 99.38% | 89.39% | 49.11% | 100.00% |
| gcc-O2-nopie | 154 | 28828 | 99.93% | 99.98% | 99.35% | 92.62% | 51.94% | 94.43% | 99.46% | 91.18% | 50.02% | 100.00% |
| gcc-O2-nounwind | 154 | 28677 | 72.14% | 99.05% | 99.34% | 91.67% | 56.21% | 94.74% | 99.09% | 88.41% | 50.29% | 100.00% |
| gcc-O2-sections | 154 | 18445 | 99.89% | 99.97% | 99.67% | 88.39% | 76.98% | 94.70% | 99.17% | 85.50% | 74.63% | 100.00% |
| gcc-O2-static | 154 | 208565 | 99.92% | 99.92% | 97.64% | 89.41% | 66.44% | 97.24% | 99.04% | 57.91% | 53.90% | 99.87% |
| gcc-O3 | 154 | 27941 | 100.00% | 99.94% | 99.27% | 89.97% | 49.20% | 92.92% | 99.44% | 89.41% | 47.72% | 99.99% |
| gcc-Os | 154 | 33081 | 99.93% | 100.00% | 99.88% | 96.99% | 60.35% | 100.00% | 98.94% | 95.40% | 56.80% | 100.00% |
| go-386 | 4 | 10400 | 91.29% | 85.87% | 97.77% | 95.47% | 64.38% | 97.45% | 99.92% | 91.71% | 99.96% | 98.14% |
| go-amd64 | 4 | 10116 | 89.40% | 82.94% | 97.81% | 60.97% | 100.00% | 98.97% | 99.75% | 89.74% | 99.20% | 98.25% |
| go-arm64 | 4 | 10099 | 90.91% | 80.98% | 96.31% | 87.57% | 100.00% | 98.77% | 100.00% | 68.88% | 99.21% | 85.57% |
| mingw32-O2 | 9 | 6679 | 90.85% | 76.47% | 99.43% | 90.82% | 73.27% | 99.63% | 88.53% | 79.84% | 69.17% | 99.76% |
| mingw64-O0 | 9 | 9415 | 99.84% | 96.15% | 100.00% | 93.48% | 99.54% | 99.78% | 99.79% | 93.52% | 80.52% | 99.72% |
| mingw64-O2 | 9 | 6614 | 99.70% | 94.19% | 100.00% | 92.76% | 99.03% | 99.23% | 98.25% | 86.34% | 68.64% | 99.76% |
| rust-O0 | 1 | 24935 | 100.00% | 100.00% | 99.84% | 66.02% | 87.82% | 99.83% | 99.78% | 62.86% | 34.12% | 96.79% |
| rust-O3 | 1 | 3841 | 100.00% | 100.00% | 93.36% | 76.04% | 68.81% | 99.85% | 99.69% | 37.37% | 72.43% | 90.65% |
| rust-O3-lto | 1 | 2519 | 100.00% | 100.00% | 90.08% | 77.20% | 62.33% | 99.49% | 99.56% | 27.21% | 70.39% | 74.62% |

## Fulgurite against binja, on the 4154 binaries binja has

"Of binja's": of the true functions binja found, how many Fulgurite found too.

| config | binaries | fulgurite recall | binja recall | of binja's | fulgurite precision | binja precision |
|---|--:|--:|--:|--:|--:|--:|
| **all** | 4154 | 98.17% | 97.69% | 98.25% | 99.09% | 91.94% |
| **M1 gate (gcc-O2, clang-O2)** | 308 | 99.96% | 97.38% | 99.96% | 99.99% | 94.30% |
| aarch64-clang-O0 | 131 | 99.63% | 99.62% | 99.63% | 98.90% | 98.15% |
| aarch64-clang-O2 | 131 | 97.06% | 96.67% | 96.96% | 95.80% | 98.07% |
| clang-O0 | 154 | 100.00% | 99.98% | 100.00% | 100.00% | 97.49% |
| clang-O1 | 154 | 100.00% | 95.36% | 100.00% | 100.00% | 97.04% |
| clang-O2 | 154 | 100.00% | 95.36% | 100.00% | 100.00% | 97.29% |
| clang-O2-cet | 154 | 100.00% | 99.06% | 100.00% | 100.00% | 95.47% |
| clang-O2-lto | 154 | 100.00% | 97.84% | 100.00% | 99.99% | 96.10% |
| clang-O2-m32 | 154 | 100.00% | 98.98% | 100.00% | 99.46% | 93.63% |
| clang-O2-nopie | 154 | 100.00% | 94.70% | 100.00% | 100.00% | 97.42% |
| clang-O2-nounwind | 154 | 65.96% | 95.35% | 68.52% | 98.47% | 97.32% |
| clang-O2-static | 154 | 99.93% | 96.97% | 99.92% | 99.92% | 89.63% |
| clang-O3 | 154 | 100.00% | 95.28% | 100.00% | 100.00% | 97.59% |
| clang-Os | 154 | 100.00% | 91.17% | 100.00% | 100.00% | 97.85% |
| clang-Oz | 154 | 100.00% | 95.10% | 100.00% | 100.00% | 97.57% |
| gcc-O0 | 154 | 100.00% | 99.99% | 100.00% | 100.00% | 96.83% |
| gcc-O0-m32 | 154 | 100.00% | 99.99% | 100.00% | 99.63% | 96.79% |
| gcc-O1 | 154 | 100.00% | 99.91% | 100.00% | 100.00% | 96.41% |
| gcc-O2 | 154 | 99.93% | 99.34% | 99.93% | 99.98% | 91.67% |
| gcc-O2-lto | 154 | 100.00% | 99.66% | 100.00% | 99.92% | 88.35% |
| gcc-O2-m32 | 154 | 100.00% | 97.68% | 100.00% | 99.49% | 95.66% |
| gcc-O2-nocet | 154 | 99.93% | 95.59% | 99.92% | 99.98% | 97.76% |
| gcc-O2-nopie | 154 | 99.93% | 99.35% | 99.93% | 99.98% | 92.62% |
| gcc-O2-nounwind | 154 | 72.14% | 99.34% | 72.49% | 99.05% | 91.67% |
| gcc-O2-sections | 154 | 99.89% | 99.67% | 99.89% | 99.97% | 88.39% |
| gcc-O2-static | 154 | 99.92% | 97.64% | 99.92% | 99.92% | 89.41% |
| gcc-O3 | 154 | 100.00% | 99.27% | 100.00% | 99.94% | 89.97% |
| gcc-Os | 154 | 99.93% | 99.88% | 99.93% | 100.00% | 96.99% |
| go-386 | 4 | 91.29% | 97.77% | 91.67% | 85.87% | 95.47% |
| go-amd64 | 4 | 89.40% | 97.81% | 89.97% | 82.94% | 60.97% |
| go-arm64 | 4 | 90.91% | 96.31% | 91.14% | 80.98% | 87.57% |
| mingw32-O2 | 9 | 90.85% | 99.43% | 91.03% | 76.47% | 90.82% |
| mingw64-O0 | 9 | 99.84% | 100.00% | 99.84% | 96.15% | 93.48% |
| mingw64-O2 | 9 | 99.70% | 100.00% | 99.70% | 94.19% | 92.76% |
| rust-O0 | 1 | 100.00% | 99.84% | 100.00% | 100.00% | 66.02% |
| rust-O3 | 1 | 100.00% | 93.36% | 100.00% | 100.00% | 76.04% |
| rust-O3-lto | 1 | 100.00% | 90.08% | 100.00% | 100.00% | 77.20% |

## Fulgurite against ghidra, on the 4154 binaries ghidra has

"Of ghidra's": of the true functions ghidra found, how many Fulgurite found too.

| config | binaries | fulgurite recall | ghidra recall | of ghidra's | fulgurite precision | ghidra precision |
|---|--:|--:|--:|--:|--:|--:|
| **all** | 4154 | 98.17% | 63.42% | 99.34% | 99.09% | 98.09% |
| **M1 gate (gcc-O2, clang-O2)** | 308 | 99.96% | 49.81% | 99.93% | 99.99% | 96.97% |
| aarch64-clang-O0 | 131 | 99.63% | 91.56% | 99.60% | 98.90% | 100.00% |
| aarch64-clang-O2 | 131 | 97.06% | 66.36% | 99.17% | 95.80% | 99.98% |
| clang-O0 | 154 | 100.00% | 69.67% | 100.00% | 100.00% | 100.00% |
| clang-O1 | 154 | 100.00% | 47.47% | 100.00% | 100.00% | 99.97% |
| clang-O2 | 154 | 100.00% | 47.65% | 100.00% | 100.00% | 99.98% |
| clang-O2-cet | 154 | 100.00% | 47.70% | 100.00% | 100.00% | 99.98% |
| clang-O2-lto | 154 | 100.00% | 63.18% | 100.00% | 99.99% | 99.67% |
| clang-O2-m32 | 154 | 100.00% | 51.20% | 100.00% | 99.46% | 97.88% |
| clang-O2-nopie | 154 | 100.00% | 49.04% | 100.00% | 100.00% | 99.96% |
| clang-O2-nounwind | 154 | 65.96% | 50.34% | 95.69% | 98.47% | 99.95% |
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
| gcc-O2-nounwind | 154 | 72.14% | 56.21% | 89.98% | 99.05% | 94.74% |
| gcc-O2-sections | 154 | 99.89% | 76.98% | 99.85% | 99.97% | 94.70% |
| gcc-O2-static | 154 | 99.92% | 66.44% | 99.88% | 99.92% | 97.24% |
| gcc-O3 | 154 | 100.00% | 49.20% | 100.00% | 99.94% | 92.92% |
| gcc-Os | 154 | 99.93% | 60.35% | 99.89% | 100.00% | 100.00% |
| go-386 | 4 | 91.29% | 64.38% | 99.64% | 85.87% | 97.45% |
| go-amd64 | 4 | 89.40% | 100.00% | 89.40% | 82.94% | 98.97% |
| go-arm64 | 4 | 90.91% | 100.00% | 90.91% | 80.98% | 98.77% |
| mingw32-O2 | 9 | 90.85% | 73.27% | 97.08% | 76.47% | 99.63% |
| mingw64-O0 | 9 | 99.84% | 99.54% | 99.90% | 96.15% | 99.78% |
| mingw64-O2 | 9 | 99.70% | 99.03% | 99.79% | 94.19% | 99.23% |
| rust-O0 | 1 | 100.00% | 87.82% | 100.00% | 100.00% | 99.83% |
| rust-O3 | 1 | 100.00% | 68.81% | 100.00% | 100.00% | 99.85% |
| rust-O3-lto | 1 | 100.00% | 62.33% | 100.00% | 100.00% | 99.49% |

## Fulgurite against angr, on the 4154 binaries angr has

"Of angr's": of the true functions angr found, how many Fulgurite found too.

| config | binaries | fulgurite recall | angr recall | of angr's | fulgurite precision | angr precision |
|---|--:|--:|--:|--:|--:|--:|
| **all** | 4154 | 98.17% | 98.52% | 98.22% | 99.09% | 72.33% |
| **M1 gate (gcc-O2, clang-O2)** | 308 | 99.96% | 99.35% | 99.96% | 99.99% | 88.54% |
| aarch64-clang-O0 | 131 | 99.63% | 100.00% | 99.63% | 98.90% | 95.98% |
| aarch64-clang-O2 | 131 | 97.06% | 99.28% | 97.04% | 95.80% | 86.31% |
| clang-O0 | 154 | 100.00% | 99.51% | 100.00% | 100.00% | 93.19% |
| clang-O1 | 154 | 100.00% | 99.23% | 100.00% | 100.00% | 88.33% |
| clang-O2 | 154 | 100.00% | 99.23% | 100.00% | 100.00% | 87.21% |
| clang-O2-cet | 154 | 100.00% | 99.29% | 100.00% | 100.00% | 87.64% |
| clang-O2-lto | 154 | 100.00% | 98.29% | 100.00% | 99.99% | 81.74% |
| clang-O2-m32 | 154 | 100.00% | 99.30% | 100.00% | 99.46% | 76.93% |
| clang-O2-nopie | 154 | 100.00% | 99.22% | 100.00% | 100.00% | 89.62% |
| clang-O2-nounwind | 154 | 65.96% | 97.76% | 66.34% | 98.47% | 86.65% |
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
| gcc-O2-nounwind | 154 | 72.14% | 99.09% | 72.16% | 99.05% | 88.41% |
| gcc-O2-sections | 154 | 99.89% | 99.17% | 99.89% | 99.97% | 85.50% |
| gcc-O2-static | 154 | 99.92% | 99.04% | 100.00% | 99.92% | 57.91% |
| gcc-O3 | 154 | 100.00% | 99.44% | 100.00% | 99.94% | 89.41% |
| gcc-Os | 154 | 99.93% | 98.94% | 99.93% | 100.00% | 95.40% |
| go-386 | 4 | 91.29% | 99.92% | 91.28% | 85.87% | 91.71% |
| go-amd64 | 4 | 89.40% | 99.75% | 89.58% | 82.94% | 89.74% |
| go-arm64 | 4 | 90.91% | 100.00% | 90.91% | 80.98% | 68.88% |
| mingw32-O2 | 9 | 90.85% | 88.53% | 93.07% | 76.47% | 79.84% |
| mingw64-O0 | 9 | 99.84% | 99.79% | 99.84% | 96.15% | 93.52% |
| mingw64-O2 | 9 | 99.70% | 98.25% | 99.69% | 94.19% | 86.34% |
| rust-O0 | 1 | 100.00% | 99.78% | 100.00% | 100.00% | 62.86% |
| rust-O3 | 1 | 100.00% | 99.69% | 100.00% | 100.00% | 37.37% |
| rust-O3-lto | 1 | 100.00% | 99.56% | 100.00% | 100.00% | 27.21% |

## Fulgurite against rizin, on the 4154 binaries rizin has

"Of rizin's": of the true functions rizin found, how many Fulgurite found too.

| config | binaries | fulgurite recall | rizin recall | of rizin's | fulgurite precision | rizin precision |
|---|--:|--:|--:|--:|--:|--:|
| **all** | 4154 | 98.17% | 57.20% | 99.42% | 99.09% | 97.30% |
| **M1 gate (gcc-O2, clang-O2)** | 308 | 99.96% | 48.36% | 100.00% | 99.99% | 100.00% |
| aarch64-clang-O0 | 131 | 99.63% | 97.64% | 100.00% | 98.90% | 97.20% |
| aarch64-clang-O2 | 131 | 97.06% | 68.85% | 100.00% | 95.80% | 90.53% |
| clang-O0 | 154 | 100.00% | 69.37% | 100.00% | 100.00% | 100.00% |
| clang-O1 | 154 | 100.00% | 46.06% | 100.00% | 100.00% | 100.00% |
| clang-O2 | 154 | 100.00% | 46.37% | 100.00% | 100.00% | 100.00% |
| clang-O2-cet | 154 | 100.00% | 47.31% | 100.00% | 100.00% | 100.00% |
| clang-O2-lto | 154 | 100.00% | 56.69% | 100.00% | 99.99% | 92.78% |
| clang-O2-m32 | 154 | 100.00% | 48.67% | 100.00% | 99.46% | 53.02% |
| clang-O2-nopie | 154 | 100.00% | 46.12% | 100.00% | 100.00% | 100.00% |
| clang-O2-nounwind | 154 | 65.96% | 46.37% | 94.74% | 98.47% | 100.00% |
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
| gcc-O2-nounwind | 154 | 72.14% | 50.29% | 96.94% | 99.05% | 100.00% |
| gcc-O2-sections | 154 | 99.89% | 74.63% | 100.00% | 99.97% | 100.00% |
| gcc-O2-static | 154 | 99.92% | 53.90% | 100.00% | 99.92% | 99.87% |
| gcc-O3 | 154 | 100.00% | 47.72% | 100.00% | 99.94% | 99.99% |
| gcc-Os | 154 | 99.93% | 56.80% | 99.99% | 100.00% | 100.00% |
| go-386 | 4 | 91.29% | 99.96% | 91.29% | 85.87% | 98.14% |
| go-amd64 | 4 | 89.40% | 99.20% | 89.53% | 82.94% | 98.25% |
| go-arm64 | 4 | 90.91% | 99.21% | 91.12% | 80.98% | 85.57% |
| mingw32-O2 | 9 | 90.85% | 69.17% | 98.77% | 76.47% | 99.76% |
| mingw64-O0 | 9 | 99.84% | 80.52% | 99.95% | 96.15% | 99.72% |
| mingw64-O2 | 9 | 99.70% | 68.64% | 99.91% | 94.19% | 99.76% |
| rust-O0 | 1 | 100.00% | 34.12% | 100.00% | 100.00% | 96.79% |
| rust-O3 | 1 | 100.00% | 72.43% | 100.00% | 100.00% | 90.65% |
| rust-O3-lto | 1 | 100.00% | 70.39% | 100.00% | 100.00% | 74.62% |

## Most functions missed by Fulgurite

| binary | true | missed | first missed |
|---|--:|--:|---|
| go-amd64/gocmd-objdump | 2804 | 346 | internal/abi.(*Type).Len, internal/abi.(*Type).Size, internal/abi.(*Kind).String, internal/abi.(*FuncType).Len |
| go-arm64/gocmd-objdump | 2798 | 317 | internal/abi.(*Type).Len, internal/abi.(*Type).Size, internal/abi.(*Kind).String, internal/abi.(*FuncType).Len |
| go-386/gocmd-objdump | 2873 | 307 | internal/abi.(*Type).Len, internal/abi.(*Type).Size, internal/abi.(*Kind).String, internal/abi.(*FuncType).Len |
| go-amd64/gocmd-addr2line | 2254 | 252 | internal/abi.(*Type).Len, internal/abi.(*Type).Size, internal/abi.(*Kind).String, internal/abi.(*FuncType).Len |
| go-amd64/gocmd-nm | 2219 | 252 | internal/abi.(*Type).Len, internal/abi.(*Type).Size, internal/abi.(*Kind).String, internal/abi.(*FuncType).Len |
| go-amd64/gocmd-gofmt | 2839 | 222 | internal/abi.(*Type).Len, internal/abi.(*Kind).String, internal/abi.(*FuncType).Len, internal/abi.(*PtrType).Len |
| go-386/gocmd-addr2line | 2329 | 221 | internal/abi.(*Type).Len, internal/abi.(*Type).Size, internal/abi.(*Kind).String, internal/abi.(*FuncType).Len |
| go-386/gocmd-nm | 2292 | 220 | internal/abi.(*Type).Len, internal/abi.(*Type).Size, internal/abi.(*Kind).String, internal/abi.(*FuncType).Len |
| go-arm64/gocmd-addr2line | 2250 | 220 | internal/abi.(*Type).Len, internal/abi.(*Type).Size, internal/abi.(*Kind).String, internal/abi.(*FuncType).Len |
| go-arm64/gocmd-nm | 2215 | 220 | internal/abi.(*Type).Len, internal/abi.(*Type).Size, internal/abi.(*Kind).String, internal/abi.(*FuncType).Len |
| mingw32-O2/sqlite-sqlite3.exe | 2113 | 214 | _WinMainCRTStartup, _ctxErrorMsg, _expertNext, _fGetsUtf8.part.0 |
| clang-O2-nounwind/sqlite-sqlite3 | 1816 | 208 | sqlite3MemTraceDeactivate, sqlite3PcacheTraceDeactivate, sqlite3_uint_init, sqlite3_base64_init |
| clang-O2-nounwind/coreutils-expr | 279 | 199 | close_stdout_set_file_name, close_stdout_set_ignore_EPIPE, mp_get_memory_functions, mp_set_memory_functions |
| gcc-O2-nounwind/coreutils-expr | 290 | 196 | close_stdout_set_file_name, close_stdout_set_ignore_EPIPE, mpn_common_scan, mpz_limbs_modify.part.0 |
| clang-O2-nounwind/groff-post-grohtml | 611 | 186 | _Z4stopv, _ZN5filesC2Ev, _ZN5files8get_fileEv, _ZN5files13start_of_listEv |
| gcc-O2-nounwind/sqlite-sqlite3 | 1858 | 181 | ctxErrorMsg, decimalFromDouble, sqlite3MemTraceDeactivate, sqlite3PcacheTraceDeactivate |
| clang-O2-nounwind/coreutils-factor | 291 | 176 | close_stdout_set_file_name, close_stdout_set_ignore_EPIPE, mp_get_memory_functions, mp_set_memory_functions |
| clang-O2-nounwind/groff-troff | 1741 | 176 | _ZN6object13add_referenceEv, _ZN6object16remove_referenceEv, _ZN13vertical_sizeC1E6vunitsS0_, _ZN4trapC2E6symbol6vunitsPS_ |
| gcc-O2-nounwind/coreutils-factor | 308 | 174 | close_stdout_set_file_name, close_stdout_set_ignore_EPIPE, mpz_limbs_modify.part.0, mpz_abs_sub_bit |
| clang-O2-nounwind/sed-sed | 196 | 161 | bad_prog, normalize_text, compile_string, compile_program |
| go-arm64/gocmd-gofmt | 2836 | 161 | internal/abi.(*Type).Len, internal/abi.(*Kind).String, internal/abi.(*FuncType).Len, internal/abi.(*PtrType).Len |
| go-386/gocmd-gofmt | 2906 | 158 | internal/abi.(*Type).Len, internal/abi.(*Kind).String, internal/abi.(*FuncType).Len, internal/abi.(*PtrType).Len |
| clang-O2-nounwind/jq-jq | 625 | 157 | stack_pop, stack_popn, stack_get_pos, path_append |
| gcc-O2-nounwind/jq-jq | 649 | 143 | frame_local_var, path_append, stack_popn, stack_get_pos |
| gcc-O2-nounwind/diffutils-diff | 266 | 136 | print_context_label, find_function, print_context_function, print_context_number_range |

## angr errors

- gcc-O0-m32/findutils-find: angr raised AngrExitError: Cannot execute following jumpkind Ijk_MapFail
- gcc-O0-m32/findutils-locate: angr raised AngrExitError: Cannot execute following jumpkind Ijk_MapFail

Fulgurite analysis time: 392.5 s in total (all binaries, one thread each).
