// SPDX-FileCopyrightText: 2025 Fraunhofer AISEC <https://aisec.fraunhofer.de>
//
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"log"

	"github.com/Fraunhofer-AISEC/he-image-testing/v0.1/fhe"
	"github.com/Fraunhofer-AISEC/he-image-testing/v0.1/util"

	"math"
	"os"

	"github.com/tuneinsight/lattigo/v6/circuits/ckks/bootstrapping"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
)

func SetupFheForHistogram(pathToImage, outputPath string) {
	image, err := util.ReadImage(pathToImage)
	if err != nil {
		panic(err)
	}

	imageGrey, err := util.MakeImageGrey(image)
	if err != nil {
		panic(err)
	}

	nrPix := len(imageGrey.Pix)
	fheProxy := fhe.FheProxyForHistogram(nrPix)

	if fheProxy.Params.MaxSlots() < nrPix {
		fmt.Printf("Number of Slots %d < Number of Pixels %d\n", fheProxy.Params.MaxSlots(), nrPix)
		os.Exit(1)
	}

	paramsBin, err := fheProxy.Params.MarshalBinary()
	if err != nil {
		panic(err)
	}
	if err := util.WriteBytesToFile(paramsBin, outputPath+"/params"); err != nil {
		log.Fatalf("Failed to write FHE parameter: %v", err)
	}
	println("Store FHE parameter at " + outputPath + "/params")

	secretKeyBin, err := fheProxy.SecretKey.MarshalBinary()
	if err != nil {
		panic(err)
	}
	if err := util.WriteBytesToFile(secretKeyBin, outputPath+"/secretKey"); err != nil {
		log.Fatalf("Failed to write secret key: %v", err)
	}
	println("Store secret key at " + outputPath + "/secretKey")

	publicKeyBin, err := fheProxy.PublicKey.MarshalBinary()
	if err != nil {
		panic(err)
	}
	if err := util.WriteBytesToFile(publicKeyBin, outputPath+"/publicKey"); err != nil {
		log.Fatalf("Failed to write public key: %v", err)
	}
	println("Store public key at " + outputPath + "/publicKey")

	evaluationKeyBin, err := fheProxy.EvaluationKey.MarshalBinary()
	if err != nil {
		panic(err)
	}
	if err := util.WriteBytesToFile(evaluationKeyBin, outputPath+"/evaluationKey"); err != nil {
		log.Fatalf("Failed to write evaluation key: %v", err)
	}
	println("Store evaluation key at " + outputPath + "/evaluationKey")

}

func SetupFheForKsTest(outputPath string) {
	fheProxy := fhe.FheProxyForKsTest()

	paramsBin, err := fheProxy.Params.MarshalBinary()
	if err != nil {
		panic(err)
	}
	if err := util.WriteBytesToFile(paramsBin, outputPath+"/params"); err != nil {
		log.Fatalf("Failed to write FHE parameter: %v", err)
	}
	println("Store FHE parameter at " + outputPath + "/params")

	secretKeyBin, err := fheProxy.SecretKey.MarshalBinary()
	if err != nil {
		panic(err)
	}
	if err := util.WriteBytesToFile(secretKeyBin, outputPath+"/secretKey"); err != nil {
		log.Fatalf("Failed to write secret key: %v", err)
	}
	println("Store secret key at " + outputPath + "/secretKey")

	publicKeyBin, err := fheProxy.PublicKey.MarshalBinary()
	if err != nil {
		panic(err)
	}
	if err := util.WriteBytesToFile(publicKeyBin, outputPath+"/publicKey"); err != nil {
		log.Fatalf("Failed to write public key: %v", err)
	}
	println("Store public key at " + outputPath + "/publicKey")

	evaluationKeyBin, err := fheProxy.EvaluationKey.MarshalBinary()
	if err != nil {
		panic(err)
	}
	if err := util.WriteBytesToFile(evaluationKeyBin, outputPath+"/evaluationKey"); err != nil {
		log.Fatalf("Failed to write evaluation key: %v", err)
	}
	println("Store evaluation key at " + outputPath + "/evaluationKey")

	btpParamsBin, err := fheProxy.BtpParams.MarshalBinary()
	if err != nil {
		panic(err)
	}
	if err := util.WriteBytesToFile(btpParamsBin, outputPath+"/btpParams"); err != nil {
		log.Fatalf("Failed to write bootstrapping parameters: %v", err)
	}
	println("Store bootstrapping parameters at " + outputPath + "/btpParams")

	btpEvalKeysBin, err := fheProxy.BtpEvalKeys.MarshalBinary()
	if err != nil {
		panic(err)
	}
	if err := util.WriteBytesToFile(btpEvalKeysBin, outputPath+"/btpEvalKeys"); err != nil {
		log.Fatalf("Failed to write bootstrapping evaluation keys: %v", err)
	}
	println("Store bootstrapping evaluation keys at " + outputPath + "/btpEvalKeys")

}

func EncryptPictureForHistogram(pathToImage, pathToParams, pathToPublicKey, outputPath string) {
	params := ckks.Parameters{}
	publicKey := &rlwe.PublicKey{}

	paramsBytes, err := util.ReadBytesFromFile(pathToParams)
	if err != nil {
		panic(err)
	}
	if err = params.UnmarshalBinary(paramsBytes); err != nil {
		panic(err)
	}

	publicKeyBytes, err := util.ReadBytesFromFile(pathToPublicKey)
	if err != nil {
		panic(err)
	}
	if err = publicKey.UnmarshalBinary(publicKeyBytes); err != nil {
		panic(err)
	}

	if err = params.UnmarshalBinary(paramsBytes); err != nil {
		panic(err)
	}

	encoder := ckks.NewEncoder(params)
	encryptor := rlwe.NewEncryptor(params, publicKey)

	println("Loaded key material from file system")

	image, err := util.ReadImage(pathToImage)
	if err != nil {
		panic(err)
	}

	imageGrey, err := util.MakeImageGrey(image)
	if err != nil {
		panic(err)
	}

	nrPix := len(imageGrey.Pix)
	pixel_arr := make([]float64, nrPix)
	for i := 0; i < nrPix; i++ {
		pixel_arr[i] = float64(imageGrey.Pix[i])
	}

	pt := ckks.NewPlaintext(params, params.MaxLevel())
	if err := encoder.Encode(pixel_arr, pt); err != nil {
		panic(err)
	}
	ct, err := encryptor.EncryptNew(pt)
	if err != nil {
		panic(err)
	}

	println("Encrypted the image")

	if err := util.SaveCiphertextsToFile([]*rlwe.Ciphertext{ct}, outputPath); err != nil {
		log.Fatalf("Failed to save ciphertexts: %v", err)
	}
	if err := util.WriteNrPix(outputPath, nrPix); err != nil {
		log.Fatalf("Failed to write number of pixels: %v", err)
	}

	println("Stored encrypted image")

}

func ComputeHistogramFhe(pathToEncryptedImage, pathToParams, pathToPublicKey, pathToEvaluationKeys, outputPath string) {
	params := ckks.Parameters{}
	publicKey := &rlwe.PublicKey{}
	evaluationKeys := &rlwe.MemEvaluationKeySet{}

	paramsBytes, err := util.ReadBytesFromFile(pathToParams)
	if err != nil {
		panic(err)
	}

	if err = params.UnmarshalBinary(paramsBytes); err != nil {
		panic(err)
	}

	publicKeyBytes, err := util.ReadBytesFromFile(pathToPublicKey)
	if err != nil {
		panic(err)
	}

	if err = publicKey.UnmarshalBinary(publicKeyBytes); err != nil {
		panic(err)
	}

	evaluationKeysBytes, err := util.ReadBytesFromFile(pathToEvaluationKeys)
	if err != nil {
		panic(err)
	}

	if err = evaluationKeys.UnmarshalBinary(evaluationKeysBytes); err != nil {
		panic(err)
	}

	encoder := ckks.NewEncoder(params)
	encryptor := rlwe.NewEncryptor(params, publicKey)

	evaluator := ckks.NewEvaluator(params, evaluationKeys)

	fp := fhe.FHEProxy{Params: params, BtpParams: bootstrapping.Parameters{}, Encryptor: *encryptor, Decryptor: rlwe.Decryptor{}, Evaluator: *evaluator, BtpEvaluator: bootstrapping.Evaluator{}, Encoder: *encoder, SecretKey: rlwe.SecretKey{}, PublicKey: rlwe.PublicKey{}, EvaluationKey: rlwe.MemEvaluationKeySet{}}

	println("Loaded key materials from file system")

	ciphertexts, nrPix, err := util.LoadCiphertextsAndNrPixFromFile(pathToEncryptedImage)
	if err != nil {
		panic(err)
	}

	out_ct := fp.CreateHistogram(ciphertexts[0], nrPix)

	println("Computed histogram based on encrypted image")

	if err := util.SaveCiphertextsToFile([]*rlwe.Ciphertext{out_ct}, outputPath); err != nil {
		log.Fatalf("Failed to save ciphertexts: %v", err)
	}

	println("Store encrypted histogram at " + outputPath)
}

func DecryptHistogram(pathToEncryptedHistogram, pathToParams, pathToSecretKey, outputPath string) {
	params := ckks.Parameters{}
	secretKey := &rlwe.SecretKey{}

	paramsBytes, err := util.ReadBytesFromFile(pathToParams)
	if err != nil {
		panic(err)
	}

	if err = params.UnmarshalBinary(paramsBytes); err != nil {
		panic(err)
	}

	secretKeyBytes, err := util.ReadBytesFromFile(pathToSecretKey)
	if err != nil {
		panic(err)
	}

	if err = secretKey.UnmarshalBinary(secretKeyBytes); err != nil {
		panic(err)
	}

	histogram, err := util.LoadCiphertextsFromFile(pathToEncryptedHistogram)
	if err != nil {
		panic(err)
	}

	encoder := ckks.NewEncoder(params)
	decryptor := rlwe.NewDecryptor(params, secretKey)

	println("Loaded key materials from files")

	out_pt := fhe.Decrypt(params, encoder, decryptor, histogram[0])

	println("Decrypt the histogram...")

	fmt.Println("| Index | Wert      |")
	fmt.Println("|-------|-----------|")

	for i := 0; i < 4; i++ {
		fmt.Printf("| %d     | %d    |\n", i, int(out_pt[i]))
	}

	fmt.Println("| ...   | ...   |")

	for i := 256 - 4; i < 256; i++ {
		fmt.Printf("| %d     | %d    |\n", i, int(out_pt[i]))
	}

	out := make([]uint64, 256)
	for i := 0; i < 256; i++ {
		out[i] = uint64(out_pt[i])
	}

	err = util.WriteToJSON(outputPath, out)
	if err != nil {
		panic(err)
	}

	println("Stored the decrypted histogram at " + outputPath)
}

func ComputeHistogramPlain(pathToImage, outputPath string) {
	image, err := util.ReadImage(pathToImage)
	if err != nil {
		fmt.Println(err)
		return
	}
	imageGrey, err := util.MakeImageGrey(image)
	if err != nil {
		fmt.Println(err)
		return
	}

	nrPix := len(imageGrey.Pix)

	data := make([]uint64, 256)
	for i := 0; i < nrPix; i++ {
		data[imageGrey.Pix[i]] += 1
	}

	for i := 1; i < 256; i++ {
		data[i] += data[i-1]
	}

	err = util.WriteToJSON(outputPath, data)
	if err != nil {
		panic(err)
	}
	println("Stored the histogram at " + outputPath)
}

func EncryptImagesForKsTest(pathToImage1, pathToImage2, pathToParams, pathToPublicKey, outputPath string) {
	params := ckks.Parameters{}
	publicKey := &rlwe.PublicKey{}

	paramsBytes, err := util.ReadBytesFromFile(pathToParams)
	if err != nil {
		panic(err)
	}
	if err = params.UnmarshalBinary(paramsBytes); err != nil {
		panic(err)
	}

	publicKeyBytes, err := util.ReadBytesFromFile(pathToPublicKey)
	if err != nil {
		panic(err)
	}
	if err = publicKey.UnmarshalBinary(publicKeyBytes); err != nil {
		panic(err)
	}

	if err = params.UnmarshalBinary(paramsBytes); err != nil {
		panic(err)
	}

	encoder := ckks.NewEncoder(params)
	encryptor := rlwe.NewEncryptor(params, publicKey)

	println("Loaded key material from file system")

	image1, err := util.ReadImage(pathToImage1)
	if err != nil {
		fmt.Println(err)
		return
	}

	image2, err := util.ReadImage(pathToImage2)
	if err != nil {
		fmt.Println(err)
		return
	}

	image1Grey, err := util.MakeImageGrey(image1)
	if err != nil {
		fmt.Println(err)
		return
	}

	image2Grey, err := util.MakeImageGrey(image2)
	if err != nil {
		fmt.Println(err)
		return
	}

	nrPix1 := len(image1Grey.Pix)
	nrPix2 := len(image2Grey.Pix)

	// Count the Pixel
	data1 := make([]uint64, 256)
	data2 := make([]uint64, 256)
	for i := 0; i < nrPix1; i++ {
		data1[image1Grey.Pix[i]] += 1
	}

	for i := 0; i < nrPix2; i++ {
		data2[image2Grey.Pix[i]] += 1
	}

	// Compute Histogram
	for i := 1; i < 256; i++ {
		data1[i] += data1[i-1]
		data2[i] += data2[i-1]
	}

	println("Computed both Histograms")

	pt1 := make([]float64, 256)
	pt2 := make([]float64, 256)

	for i := range 256 {
		pt1[i] = float64(data1[i]) / float64(nrPix1)
		pt2[i] = float64(data2[i]) / float64(nrPix2)
	}

	log.Printf("pt1: %v", pt1[:10])
	log.Printf("pt2: %v", pt2[:10])

	n_arr := make([]float64, 256)
	m_arr := make([]float64, 256)
	n_inverse_arr := make([]float64, 256)
	m_inverse_arr := make([]float64, 256)

	for i := 0; i < 256; i++ {
		n_arr[i] = float64(nrPix1)
		m_arr[i] = float64(nrPix2)
		n_inverse_arr[i] = 1 / float64(nrPix1)
		m_inverse_arr[i] = 1 / float64(nrPix2)
	}

	ct1 := fhe.Encrypt(params, encoder, encryptor, pt1)
	ct2 := fhe.Encrypt(params, encoder, encryptor, pt2)

	n := fhe.Encrypt(params, encoder, encryptor, n_arr)
	m := fhe.Encrypt(params, encoder, encryptor, m_arr)

	n_inv := fhe.Encrypt(params, encoder, encryptor, n_inverse_arr)
	m_inv := fhe.Encrypt(params, encoder, encryptor, m_inverse_arr)

	println("Computed Ciphertexts")

	if err := util.SaveCiphertextsToFile([]*rlwe.Ciphertext{ct1, ct2, n, m, n_inv, m_inv}, outputPath); err != nil {
		log.Fatalf("Failed to save ciphertexts: %v", err)
	}

	println("Stored Ciphertexts at " + outputPath)
}

func ComputeKsTest(pathToCiphertext, pathToParams, pathToPublicKey, pathToEvaluationKeys, outputPath, pathToBpParams, pathToBpKey string) {
	params := ckks.Parameters{}
	publicKey := &rlwe.PublicKey{}
	evaluationKeys := &rlwe.MemEvaluationKeySet{}

	paramsBytes, err := util.ReadBytesFromFile(pathToParams)
	if err != nil {
		panic(err)
	}

	if err = params.UnmarshalBinary(paramsBytes); err != nil {
		panic(err)
	}

	publicKeyBytes, err := util.ReadBytesFromFile(pathToPublicKey)
	if err != nil {
		panic(err)
	}

	if err = publicKey.UnmarshalBinary(publicKeyBytes); err != nil {
		panic(err)
	}

	evaluationKeysBytes, err := util.ReadBytesFromFile(pathToEvaluationKeys)
	if err != nil {
		panic(err)
	}

	if err = evaluationKeys.UnmarshalBinary(evaluationKeysBytes); err != nil {
		panic(err)
	}

	encoder := ckks.NewEncoder(params)
	encryptor := rlwe.NewEncryptor(params, publicKey)

	evaluator := ckks.NewEvaluator(params, evaluationKeys)

	println("Loaded key materials from file system")

	cts, err := util.LoadCiphertextsFromFile(pathToCiphertext)
	if err != nil {
		panic(err)
	}

	println("Loaded encrypted histograms from file system")

	btpParams := bootstrapping.Parameters{}
	btpParamsBytes, err := util.ReadBytesFromFile(pathToBpParams)
	if err != nil {
		panic(err)
	}

	if err = btpParams.UnmarshalBinary(btpParamsBytes); err != nil {
		panic(err)
	}

	btpEvalKeys := bootstrapping.EvaluationKeys{}
	btpEvalKeysBytes, err := util.ReadBytesFromFile(pathToBpKey)
	if err != nil {
		panic(err)
	}

	if err = btpEvalKeys.UnmarshalBinary(btpEvalKeysBytes); err != nil {
		panic(err)
	}

	btpEvaluator, err := bootstrapping.NewEvaluator(btpParams, &btpEvalKeys)
	if err != nil {
		panic(err)
	}

	fp := fhe.FHEProxy{Params: params, BtpParams: btpParams, Encryptor: *encryptor, Decryptor: rlwe.Decryptor{}, Evaluator: *evaluator, BtpEvaluator: *btpEvaluator, Encoder: *encoder, SecretKey: rlwe.SecretKey{}, PublicKey: rlwe.PublicKey{}, EvaluationKey: rlwe.MemEvaluationKeySet{}}

	out_ct := fp.EvaluateKsTest(cts[0], cts[1], cts[2], cts[3], cts[4], cts[5])

	if err := util.SaveCiphertextsToFile([]*rlwe.Ciphertext{out_ct}, outputPath); err != nil {
		log.Fatalf("Failed to save ciphertexts: %v", err)
	}

	println("Stored Encrypted KS Test result at " + outputPath)
}

func EncryptHistogramsForKsTest(pathToHisto1, pathToHisto2, pathToParams, pathToPublicKey, outputPath string) {
	params := ckks.Parameters{}
	publicKey := &rlwe.PublicKey{}

	paramsBytes, err := util.ReadBytesFromFile(pathToParams)
	if err != nil {
		panic(err)
	}

	if err = params.UnmarshalBinary(paramsBytes); err != nil {
		panic(err)
	}

	publicKeyBytes, err := util.ReadBytesFromFile(pathToPublicKey)
	if err != nil {
		panic(err)
	}

	if err = publicKey.UnmarshalBinary(publicKeyBytes); err != nil {
		panic(err)
	}

	encoder := ckks.NewEncoder(params)
	encryptor := rlwe.NewEncryptor(params, publicKey)

	println("Loaded key materials from file system")

	data1, err := util.ReadFromJSON(pathToHisto1)
	if err != nil {
		panic(err)
	}

	data2, err := util.ReadFromJSON(pathToHisto2)
	if err != nil {
		panic(err)
	}

	nrPix1 := int(data1[255])
	nrPix2 := int(data2[255])

	pt1 := make([]float64, 256)
	pt2 := make([]float64, 256)

	for i := range 256 {
		pt1[i] = float64(data1[i]) / float64(nrPix1)
		pt2[i] = float64(data2[i]) / float64(nrPix2)
	}

	n_arr := make([]float64, 256)
	m_arr := make([]float64, 256)
	n_inverse_arr := make([]float64, 256)
	m_inverse_arr := make([]float64, 256)

	for i := 0; i < 256; i++ {
		n_arr[i] = float64(nrPix1)
		m_arr[i] = float64(nrPix2)
		n_inverse_arr[i] = 1 / float64(nrPix1)
		m_inverse_arr[i] = 1 / float64(nrPix2)
	}

	ct1 := fhe.Encrypt(params, encoder, encryptor, pt1)
	ct2 := fhe.Encrypt(params, encoder, encryptor, pt2)

	n := fhe.Encrypt(params, encoder, encryptor, n_arr)
	m := fhe.Encrypt(params, encoder, encryptor, m_arr)

	n_inv := fhe.Encrypt(params, encoder, encryptor, n_inverse_arr)
	m_inv := fhe.Encrypt(params, encoder, encryptor, m_inverse_arr)

	println("Computed Ciphertexts")

	if err := util.SaveCiphertextsToFile([]*rlwe.Ciphertext{ct1, ct2, n, m, n_inv, m_inv}, outputPath); err != nil {
		log.Fatalf("Failed to save ciphertexts: %v", err)
	}

	println("Stored Ciphertexts at " + outputPath)

}

func DecryptKsTestResult(pathToKsTestResult, pathToParams, pathToSecretKey string) {
	params := ckks.Parameters{}
	secretKey := &rlwe.SecretKey{}

	paramsBytes, err := util.ReadBytesFromFile(pathToParams)
	if err != nil {
		panic(err)
	}

	if err = params.UnmarshalBinary(paramsBytes); err != nil {
		panic(err)
	}

	secretKeyBytes, err := util.ReadBytesFromFile(pathToSecretKey)
	if err != nil {
		panic(err)
	}

	if err = secretKey.UnmarshalBinary(secretKeyBytes); err != nil {
		panic(err)
	}

	result, err := util.LoadCiphertextsFromFile(pathToKsTestResult)
	if err != nil {
		panic(err)
	}

	encoder := ckks.NewEncoder(params)
	decryptor := rlwe.NewDecryptor(params, secretKey)

	println("Loaded key materials from files")

	out_pt := fhe.Decrypt(params, encoder, decryptor, result[0])

	log.Printf("OutPt: %v", out_pt[:10])

	println("Decrypt the output bit...")
	if int(math.Round(out_pt[0])) == 1 {
		println("The grey distribution of both images differ.")
	} else {
		println("The grey distribution of both images may be equal.")
	}
}

func PrintHistogram(pathIn, pathOut string) {
	data, err := util.ReadFromJSON(pathIn)
	if err != nil {
		panic(err)
	}
	err = util.SaveLinePNG(data, pathOut)
	if err != nil {
		panic(err)
	}
}
