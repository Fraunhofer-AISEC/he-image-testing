<!-- 
SPDX-FileCopyrightText: 2025 Fraunhofer AISEC <https://aisec.fraunhofer.de>

SPDX-License-Identifier: Apache-2.0
-->

## Project Overview

This project demonstrates how to apply the Kolmogorov-Smirnov (KS) statistical test to encrypted medical images using Fully Homomorphic Encryption (FHE).

### Purpose
The KS test is a non-parametric statistical method used to compare the distributions of two datasets. In medical imaging, it can be used to compare grayscale histograms of images, which is useful for identifying differences between healthy and diseased tissue. For example, the KS test can help detect cancer cells by comparing the distribution of pixel intensities in medical images. (https://link.springer.com/chapter/10.1007/978-3-540-24768-5_100)

### Privacy-Preserving Analysis
To protect patient privacy, all image data is encrypted using FHE before any analysis is performed. FHE is a cryptographic technique that allows computations to be carried out directly on encrypted data, without needing to decrypt it first. This means sensitive medical images can be analyzed and compared without ever exposing the raw data.

### How FHE Works
Fully Homomorphic Encryption enables mathematical operations (such as addition and multiplication) to be performed on ciphertexts. The results, when decrypted, match the outcome of the same operations performed on the plaintext. In this project, FHE is used to compute histograms and perform the KS test on encrypted images, ensuring that all intermediate and final results remain confidential.

### Workflow
1. Medical images are encrypted using FHE.
2. Histograms are computed on encrypted images.
3. The KS test is applied to compare encrypted histograms, enabling statistical analysis without revealing image contents.

This approach allows secure, privacy-preserving medical image analysis, which is especially important for sensitive applications such as cancer detection.

### Images for Testing
For testing the KS test, we used [Breast Histology Images](https://www.kaggle.com/datasets/simjeg/lymphoma-subtype-classification-fl-vs-cll/data) available at Kaggle.

## Build the Project

`go build -o app .`

## Commands

### Compute Histogram with FHE

#### Setup for histograms
`./app setup-fhe-histogram --image=images/negative_1.jpg --output=demoHisto`

Store FHE parameter at demoHisto/params

Store secret key at demoHisto/secretKey

Store public key at demoHisto/publicKey

Store evaluation key at demoHisto/evaluationKey

#### Encrypt image
`./app encrypt-picture --image=images/negative_1.jpg --params=demoHisto/params --publicKey=demoHisto/publicKey --output=demoHisto/encryptedImage`

Loaded key material from file system

Encrypted the image

Stored encrypted image

#### Compute histogram using FHE
`./app compute-histogram --encryptedImage=demoHisto/encryptedImage --params=demoHisto/params --publicKey=demoHisto/publicKey --evaluationKey=demoHisto/evaluationKey --output=demoHisto/encryptedHistogram`

Loaded key materials from file system

Computed histogram based on encrypted image

Store encrypted histogram at demoHisto/encryptedHistogram

#### Decrypt histogram
`./app decrypt-histogram --encryptedHistogram=demoHisto/encryptedHistogram --params=demoHisto/params --secretKey=demoHisto/secretKey --output=demoHisto/decryptedHistogram.json`

Loaded key materials from files

Decrypt the histogram...

| Index | Wert      |
|-------|-----------|
| 0     | 0    |
| 1     | 0    |
| 2     | 0    |
| 3     | 0    |
| ...   | ...   |
| 252     | 2500    |
| 253     | 2500    |
| 254     | 2500    |
| 255     | 2500    |

Stored the decrypted histogram at demoHisto/decryptedHistogram.json

#### Print decrypted histogram

`./app print-histogram --input=demoHisto/decryptedHistogram.json --output=demoHisto/decryptedHistogram.png`

Output: Image at demoHisto/decryptedHistogram.png

### Compute histogram in plaintext

#### Compute histogram
`./app compute-histogram-plain --image=images/negative_1.jpg --output=demoHisto/Histogram.json`

Stored the histogram at demoHisto/Histogram.json

#### Print histogram
`./app print-histogram --input=demoHisto/Histogram.json --output=demoHisto/Histogram.png`

Output: Image at demoHisto/Histogram.png

### Compute KS test based on images

In this case, the histograms are computed in plaintext from two images. Afterwards, the KS test is performed to compare the two histograms.

#### Setup for KS-Test
`./app setup-fhe-ks-test --output=demoKsTest`

Store FHE parameter at demoKsTest/params

Store secret key at demoKsTest/secretKey

Store public key at demoKsTest/publicKey

Store evaluation key at demoKsTest/evaluationKey

#### Encrypt images for KS test
`./app encrypt-images-ks-test --image1=images/negative_1.jpg --image2=images/positive_1.jpg --params=demoKsTest/params --publicKey=demoKsTest/publicKey --output=demoKsTest/encryptedImages`

Loaded key material from file system

Computed both Histograms

Computed Ciphertexts

Stored Ciphertexts at demoKsTest/encryptedImages

#### Compute KS test on images
`./app compute-ks-test --input=demoKsTest/encryptedImages --params=demoKsTest/params --publicKey=demoKsTest/publicKey --evaluationKey=demoKsTest/evaluationKey --output=demoKsTest/resultImageBased --btpEvalKeys=demoKsTest/btpEvalKeys --btpParams=demoKsTest/btpParams`

Loaded key materials from file system

Loaded encrypted histograms from file system

Evaluating the test took 11.352463 seconds

Stored Encrypted KS Test result at demoKsTest/resultImageBased

#### Decrypt KS test result
`./app decrypt-ks-test-result --input=demoKsTest/resultImageBased --params=demoKsTest/params --secretKey=demoKsTest/secretKey`

Loaded key materials from files

Decrypt the output bit...

The grey distribution of both images differ.

### Compute KS test based on precomputed histograms

In this case, the KS test is performed on two histograms. These histograms can be precomputed either using FHE or in plaintext.

#### Setup for KS-Test
`./app setup-fhe-ks-test --output=demoKsTest`

Store FHE parameter at demoKsTest/params

Store secret key at demoKsTest/secretKey

Store public key at demoKsTest/publicKey

Store evaluation key at demoKsTest/evaluationKey

#### Encrypt histograms for KS test
`./app encrypt-histograms-ks-test --histogram1=demoHisto/decryptedHistogram.json --histogram2=demoHisto/Histogram.json --params=demoKsTest/params --publicKey=demoKsTest/publicKey --output=demoKsTest/encryptedHistograms`

Loaded key materials from file system

Computed Ciphertexts

Stored Ciphertexts at demoKsTest/encryptedHistograms

#### Compute KS test on encrypted histograms
`./app compute-ks-test --input=demoKsTest/encryptedHistograms --params=demoKsTest/params --publicKey=demoKsTest/publicKey --evaluationKey=demoKsTest/evaluationKey --output=demoKsTest/resultHistogramBased --btpEvalKeys=demoKsTest/btpEvalKeys --btpParams=demoKsTest/btpParams`

Loaded key materials from file system

Loaded encrypted histograms from file system

Evaluating the test took 11.356742 seconds

Stored Encrypted KS Test result at demoKsTest/resultHistogramBased

#### Decrypt KS test result 
`./app decrypt-ks-test-result --input=demoKsTest/resultHistogramBased --params=demoKsTest/params --secretKey=demoKsTest/secretKey`

Loaded key materials from files

Decrypt the output bit...

The grey distribution of both images may be equal.

## License

This project is licensed under the Apach License - see the LICENSE file.

Dependencies are listed in [THIRD-PARTY-LICENSES.csv](LICENSES/THIRD-PARTY-LICENSES.csv), each with their own licenses.
