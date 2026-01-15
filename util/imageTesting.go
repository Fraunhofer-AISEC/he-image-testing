// SPDX-FileCopyrightText: 2025 Fraunhofer AISEC <https://aisec.fraunhofer.de>
//
// SPDX-License-Identifier: Apache-2.0

package util

import (
	"image"
	"image/draw"
	"image/jpeg"
	"log"
	"os"
)

func ReadImage(path string) (image.Image, error) {

	err := ValidatePath(path)
	if err != nil {
		log.Fatalf("Path validation failed: %v", err)
	}
	// #nosec G304
	existingImageFile, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := existingImageFile.Close(); cerr != nil {
			log.Printf("Warning: failed to close file %s: %v", path, cerr)
		}
	}()

	imageData, err := jpeg.Decode(existingImageFile)
	if err != nil {
		return nil, err
	}

	if _, err := existingImageFile.Seek(0, 0); err != nil {
		return nil, err
	}
	return imageData, nil
}

func MakeImageGrey(inImage image.Image) (image.Gray, error) {
	result := image.NewGray(inImage.Bounds())
	draw.Draw(result, result.Bounds(), inImage, inImage.Bounds().Min, draw.Src)
	return *result, nil
}
