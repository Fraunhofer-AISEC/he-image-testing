// SPDX-FileCopyrightText: 2025 Fraunhofer AISEC <https://aisec.fraunhofer.de>
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Fraunhofer-AISEC/he-image-testing/v0.1/api"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: <command> [arguments]")
		fmt.Println("Available commands:")
		fmt.Println("  setup-fhe-histogram")
		fmt.Println("  setup-fhe-ks-test")
		fmt.Println("  encrypt-picture")
		fmt.Println("  compute-histogram")
		fmt.Println("  decrypt-histogram")
		fmt.Println("  compute-histogram-plain")
		fmt.Println("  print-histogram")
		fmt.Println("  encrypt-images-ks-test")
		fmt.Println("  encrypt-histograms-ks-test")
		fmt.Println("  compute-ks-test")
		fmt.Println("  decrypt-ks-test-result")
		os.Exit(1)
	}

	switch os.Args[1] {
	case "setup-fhe-histogram":
		setupHistogramCmd := flag.NewFlagSet("setup-histogram", flag.ExitOnError)
		imagePath := setupHistogramCmd.String("image", "", "Path to the image")
		outputDir := setupHistogramCmd.String("output", "", "Output directory")
		if err := setupHistogramCmd.Parse(os.Args[2:]); err != nil {
			fmt.Println("Error parsing arguments:", err)
			os.Exit(1)
		}
		if *imagePath == "" || *outputDir == "" {
			fmt.Println("Error: --image and --output are required")
			setupHistogramCmd.Usage()
			os.Exit(1)
		}
		api.SetupFheForHistogram(*imagePath, *outputDir)

	case "setup-fhe-ks-test":
		setupKsTestCmd := flag.NewFlagSet("setup-ks-test", flag.ExitOnError)
		outputDir := setupKsTestCmd.String("output", "", "Output directory")
		if err := setupKsTestCmd.Parse(os.Args[2:]); err != nil {
			fmt.Println("Error parsing arguments:", err)
			os.Exit(1)
		}
		if *outputDir == "" {
			fmt.Println("Error: --output is required")
			setupKsTestCmd.Usage()
			os.Exit(1)
		}
		api.SetupFheForKsTest(*outputDir)

	case "encrypt-picture":
		encryptPictureCmd := flag.NewFlagSet("encrypt-picture", flag.ExitOnError)
		imagePath := encryptPictureCmd.String("image", "", "Path to the image")
		paramsPath := encryptPictureCmd.String("params", "", "Path to parameters")
		publicKeyPath := encryptPictureCmd.String("publicKey", "", "Path to public key")
		outputPath := encryptPictureCmd.String("output", "", "Path to encrypted image output")
		if err := encryptPictureCmd.Parse(os.Args[2:]); err != nil {
			fmt.Println("Error parsing arguments:", err)
			os.Exit(1)
		}
		if *imagePath == "" || *paramsPath == "" || *publicKeyPath == "" || *outputPath == "" {
			fmt.Println("Error: --image, --params, --publicKey and --output are required")
			encryptPictureCmd.Usage()
			os.Exit(1)
		}
		api.EncryptPictureForHistogram(*imagePath, *paramsPath, *publicKeyPath, *outputPath)

	case "compute-histogram":
		computeHistogramCmd := flag.NewFlagSet("compute-histogram", flag.ExitOnError)
		encryptedImagePath := computeHistogramCmd.String("encryptedImage", "", "Path to encrypted image")
		paramsPath := computeHistogramCmd.String("params", "", "Path to parameters")
		publicKeyPath := computeHistogramCmd.String("publicKey", "", "Path to public key")
		evaluationKeyPath := computeHistogramCmd.String("evaluationKey", "", "Path to evaluation key")
		outputPath := computeHistogramCmd.String("output", "", "Path to encrypted histogram output")
		if err := computeHistogramCmd.Parse(os.Args[2:]); err != nil {
			fmt.Println("Error parsing arguments:", err)
			os.Exit(1)
		}
		if *encryptedImagePath == "" || *paramsPath == "" || *publicKeyPath == "" || *evaluationKeyPath == "" || *outputPath == "" {
			fmt.Println("Error: All arguments are required")
			computeHistogramCmd.Usage()
			os.Exit(1)
		}
		api.ComputeHistogramFhe(*encryptedImagePath, *paramsPath, *publicKeyPath, *evaluationKeyPath, *outputPath)

	case "decrypt-histogram":
		decryptHistogramCmd := flag.NewFlagSet("decrypt-histogram", flag.ExitOnError)
		encryptedHistogramPath := decryptHistogramCmd.String("encryptedHistogram", "", "Path to encrypted histogram")
		paramsPath := decryptHistogramCmd.String("params", "", "Path to parameters")
		secretKeyPath := decryptHistogramCmd.String("secretKey", "", "Path to secret key")
		outputPath := decryptHistogramCmd.String("output", "", "Path to decrypted histogram output")
		if err := decryptHistogramCmd.Parse(os.Args[2:]); err != nil {
			fmt.Println("Error parsing arguments:", err)
			os.Exit(1)
		}
		if *encryptedHistogramPath == "" || *paramsPath == "" || *secretKeyPath == "" || *outputPath == "" {
			fmt.Println("Error: All arguments are required")
			decryptHistogramCmd.Usage()
			os.Exit(1)
		}
		api.DecryptHistogram(*encryptedHistogramPath, *paramsPath, *secretKeyPath, *outputPath)

	case "compute-histogram-plain":
		computeHistogramPlainCmd := flag.NewFlagSet("compute-histogram-plain", flag.ExitOnError)
		imagePath := computeHistogramPlainCmd.String("image", "", "Path to the image")
		outputPath := computeHistogramPlainCmd.String("output", "", "Path to histogram output")
		if err := computeHistogramPlainCmd.Parse(os.Args[2:]); err != nil {
			fmt.Println("Error parsing arguments:", err)
			os.Exit(1)
		}
		if *imagePath == "" || *outputPath == "" {
			fmt.Println("Error: --image and --output are required")
			computeHistogramPlainCmd.Usage()
			os.Exit(1)
		}
		api.ComputeHistogramPlain(*imagePath, *outputPath)

	case "print-histogram":
		printHistogramCmd := flag.NewFlagSet("print-histogram", flag.ExitOnError)
		inputPath := printHistogramCmd.String("input", "", "Path to histogram file")
		outputPath := printHistogramCmd.String("output", "", "Path to image output")
		if err := printHistogramCmd.Parse(os.Args[2:]); err != nil {
			fmt.Println("Error parsing arguments:", err)
			os.Exit(1)
		}
		if *inputPath == "" || *outputPath == "" {
			fmt.Println("Error: --input and --output are required")
			printHistogramCmd.Usage()
			os.Exit(1)
		}
		api.PrintHistogram(*inputPath, *outputPath)

	case "encrypt-images-ks-test":
		encryptImagesCmd := flag.NewFlagSet("encrypt-images-ks-test", flag.ExitOnError)
		image1Path := encryptImagesCmd.String("image1", "", "Path to first image")
		image2Path := encryptImagesCmd.String("image2", "", "Path to second image")
		paramsPath := encryptImagesCmd.String("params", "", "Path to parameters")
		publicKeyPath := encryptImagesCmd.String("publicKey", "", "Path to public key")
		outputPath := encryptImagesCmd.String("output", "", "Path to encrypted image output")
		if err := encryptImagesCmd.Parse(os.Args[2:]); err != nil {
			fmt.Println("Error parsing arguments:", err)
			os.Exit(1)
		}
		if *image1Path == "" || *image2Path == "" || *paramsPath == "" || *publicKeyPath == "" || *outputPath == "" {
			fmt.Println("Error: All arguments are required")
			encryptImagesCmd.Usage()
			os.Exit(1)
		}
		api.EncryptImagesForKsTest(*image1Path, *image2Path, *paramsPath, *publicKeyPath, *outputPath)

	case "encrypt-histograms-ks-test":
		encryptHistogramsCmd := flag.NewFlagSet("encrypt-histograms-ks-test", flag.ExitOnError)
		histogram1Path := encryptHistogramsCmd.String("histogram1", "", "Path to first histogram")
		histogram2Path := encryptHistogramsCmd.String("histogram2", "", "Path to second histogram")
		paramsPath := encryptHistogramsCmd.String("params", "", "Path to parameters")
		publicKeyPath := encryptHistogramsCmd.String("publicKey", "", "Path to public key")
		outputPath := encryptHistogramsCmd.String("output", "", "Path to encrypted histogram output")
		if err := encryptHistogramsCmd.Parse(os.Args[2:]); err != nil {
			fmt.Println("Error parsing arguments:", err)
			os.Exit(1)
		}
		if *histogram1Path == "" || *histogram2Path == "" || *paramsPath == "" || *publicKeyPath == "" || *outputPath == "" {
			fmt.Println("Error: All arguments are required")
			encryptHistogramsCmd.Usage()
			os.Exit(1)
		}
		api.EncryptHistogramsForKsTest(*histogram1Path, *histogram2Path, *paramsPath, *publicKeyPath, *outputPath)

	case "compute-ks-test":
		computeKsTestCmd := flag.NewFlagSet("compute-ks-test", flag.ExitOnError)
		inputPath := computeKsTestCmd.String("input", "", "Path to input file (e.g., demoKsTest/encryptedImages)")
		paramsPath := computeKsTestCmd.String("params", "", "Path to parameters (e.g., demoKsTest/params)")
		publicKeyPath := computeKsTestCmd.String("publicKey", "", "Path to public key (e.g., demoKsTest/publicKey)")
		evaluationKeyPath := computeKsTestCmd.String("evaluationKey", "", "Path to evaluation key (e.g., demoKsTest/evaluationKey)")
		outputPath := computeKsTestCmd.String("output", "", "Path to output (e.g., demoKsTest/resultImageBased)")
		btpParamsPath := computeKsTestCmd.String("btpParams", "", "Path to bootstrapping parameters (e.g., demoKsTest/btpParams)")
		btpKeysPath := computeKsTestCmd.String("btpEvalKeys", "", "Path to bootstrapping evaluation keys (e.g., demoKsTest/btpEvalKeys)")
		if err := computeKsTestCmd.Parse(os.Args[2:]); err != nil {
			fmt.Println("Error parsing arguments:", err)
			os.Exit(1)
		}
		if *inputPath == "" || *paramsPath == "" || *publicKeyPath == "" || *evaluationKeyPath == "" || *outputPath == "" || *btpParamsPath == "" || *btpKeysPath == "" {
			fmt.Println("Error: All arguments are required")
			computeKsTestCmd.Usage()
			os.Exit(1)
		}
		api.ComputeKsTest(*inputPath, *paramsPath, *publicKeyPath, *evaluationKeyPath, *outputPath, *btpParamsPath, *btpKeysPath)

	case "decrypt-ks-test-result":
		decryptKsTestResultCmd := flag.NewFlagSet("decrypt-ks-test-result", flag.ExitOnError)
		inputPath := decryptKsTestResultCmd.String("input", "", "Path to input file")
		paramsPath := decryptKsTestResultCmd.String("params", "", "Path to parameters")
		secretKeyPath := decryptKsTestResultCmd.String("secretKey", "", "Path to secret key")
		if err := decryptKsTestResultCmd.Parse(os.Args[2:]); err != nil {
			fmt.Println("Error parsing arguments:", err)
			os.Exit(1)
		}
		if *inputPath == "" || *paramsPath == "" || *secretKeyPath == "" {
			fmt.Println("Error: All arguments are required")
			decryptKsTestResultCmd.Usage()
			os.Exit(1)
		}
		api.DecryptKsTestResult(*inputPath, *paramsPath, *secretKeyPath)

	default:
		fmt.Println("Unknown command:", os.Args[1])
		fmt.Println("Use --help for more information.")
		os.Exit(1)
	}
}
