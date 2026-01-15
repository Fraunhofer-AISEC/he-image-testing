// SPDX-FileCopyrightText: 2025 Fraunhofer AISEC <https://aisec.fraunhofer.de>
//
// SPDX-License-Identifier: Apache-2.0

package util

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/wcharczuk/go-chart/v2"
)

func WriteToJSON(path string, data []uint64) error {
	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0600)
}

func ReadFromJSON(path string) ([]int64, error) {
	err := ValidatePath(path)
	if err != nil {
		log.Fatalf("Path validation failed: %v", err)
	}
	// #nosec G304
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var data []int64
	if err := json.Unmarshal(b, &data); err != nil {
		return nil, err
	}
	return data, nil
}

func SaveLinePNG(data []int64, outPath string) error {
	xValues := make([]float64, len(data))
	yValues := make([]float64, len(data))
	for i, v := range data {
		xValues[i] = float64(i)
		yValues[i] = float64(v) / float64(data[255])
	}

	HistoChart := chart.Chart{
		XAxis: chart.XAxis{
			Name: "Grayscale Value",
		},
		YAxis: chart.YAxis{
			Name: "Probability",
		},
		Series: []chart.Series{
			chart.ContinuousSeries{
				XValues: xValues,
				YValues: yValues,
				Style: chart.Style{
					StrokeColor: chart.GetDefaultColor(0),
					StrokeWidth: 2.0,
				},
			},
		},
	}

	err := ValidatePath(outPath)
	if err != nil {
		log.Fatalf("Path validation failed: %v", err)
	}
	// #nosec G304
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			log.Printf("Warning: failed to close file %s: %v", outPath, cerr)
		}
	}()
	return HistoChart.Render(chart.PNG, f)
}

func WriteBytesToFile(data []byte, path string) error {
	err := ValidatePath(path)
	if err != nil {
		log.Fatalf("Path validation failed: %v", err)
	}
	// #nosec G304
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := file.Close(); cerr != nil {
			log.Printf("Warning: failed to close file %s: %v", path, cerr)
		}
	}()
	_, err = file.Write(data)
	if err != nil {
		return err
	}
	return nil
}

func ReadBytesFromFile(path string) ([]byte, error) {
	err := ValidatePath(path)
	if err != nil {
		log.Fatalf("Path validation failed: %v", err)
	}
	// #nosec G304
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return data, nil
}

func SaveCiphertextsToFile(ciphertexts []*rlwe.Ciphertext, path string) error {
	err := ValidatePath(path)
	if err != nil {
		log.Fatalf("Path validation failed: %v", err)
	}
	// #nosec G304
	file, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("error creating file: %v", err)
	}
	defer func() {
		if cerr := file.Close(); cerr != nil {
			log.Printf("Warning: failed to close file %s: %v", path, cerr)
		}
	}()

	for _, ciphertext := range ciphertexts {
		data, err := ciphertext.MarshalBinary()
		if err != nil {
			return fmt.Errorf("error serializing ciphertext: %v", err)
		}
		length := int64(len(data))
		if err := writeInt64(file, length); err != nil {
			return fmt.Errorf("error writing length: %v", err)
		}
		if _, err := file.Write(data); err != nil {
			return fmt.Errorf("error writing data: %v", err)
		}
		if _, err := file.Write([]byte{0xFF}); err != nil {
			return fmt.Errorf("error writing separator marker: %v", err)
		}
	}
	return nil
}

func LoadCiphertextsFromFile(path string) ([]*rlwe.Ciphertext, error) {
	err := ValidatePath(path)
	if err != nil {
		log.Fatalf("Path validation failed: %v", err)
	}
	// #nosec G304
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("error opening file: %v", err)
	}
	defer func() {
		if cerr := file.Close(); cerr != nil {
			log.Printf("Warning: failed to close file %s: %v", path, cerr)
		}
	}()

	var ciphertexts []*rlwe.Ciphertext

	for {
		length, err := readInt64(file)
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("error reading length: %v", err)
		}
		data := make([]byte, length)
		_, err = file.Read(data)
		if err != nil {
			return nil, fmt.Errorf("error reading data: %v", err)
		}
		ciphertext := new(rlwe.Ciphertext)
		if err := ciphertext.UnmarshalBinary(data); err != nil {
			return nil, fmt.Errorf("error deserializing ciphertext: %v", err)
		}
		ciphertexts = append(ciphertexts, ciphertext)
		// Read the separator marker (1 byte)
		marker := make([]byte, 1)
		_, err = file.Read(marker)
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("error reading separator marker: %v", err)
		}
		// Check if the marker is correct
		if marker[0] != 0xFF {
			return nil, fmt.Errorf("invalid separator marker found")
		}
	}

	return ciphertexts, nil
}

func readInt64(file *os.File) (int64, error) {
	buf := make([]byte, 8)
	_, err := file.Read(buf)
	if err != nil {
		return 0, err
	}
	val := binary.BigEndian.Uint64(buf)
	if val > uint64(math.MaxInt64) {
		return 0, fmt.Errorf("value too large for int64: %d", val)
	}
	return int64(val), nil
}

func writeInt64(file *os.File, value int64) error {
	buf := make([]byte, 8)
	for i := uint(0); i < 8; i++ {
		buf[i] = byte(value >> (56 - i*8))
	}
	_, err := file.Write(buf)
	return err
}

func WriteNrPix(filePath string, number int) error {
	err := ValidatePath(filePath)
	if err != nil {
		log.Fatalf("Path validation failed: %v", err)
	}
	// #nosec G304
	file, err := os.OpenFile(filePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("error opening file: %v", err)
	}
	defer func() {
		if cerr := file.Close(); cerr != nil {
			log.Printf("Warning: failed to close file %s: %v", filePath, cerr)
		}
	}()

	writer := bufio.NewWriter(file)
	if _, err = fmt.Fprintf(writer, "\n%d\n", number); err != nil {
		return fmt.Errorf("error writing to file: %v", err)
	}

	// Flush the buffer
	err = writer.Flush()
	if err != nil {
		return fmt.Errorf("error flushing buffer: %v", err)
	}

	return nil
}

func LoadCiphertextsAndNrPixFromFile(path string) ([]*rlwe.Ciphertext, int, error) {
	err := ValidatePath(path)
	if err != nil {
		log.Fatalf("Path validation failed: %v", err)
	}
	// #nosec G304
	file, err := os.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("error opening file: %v", err)
	}
	defer func() {
		if cerr := file.Close(); cerr != nil {
			log.Printf("Warning: failed to close file %s: %v", path, cerr)
		}
	}()

	var ciphertexts []*rlwe.Ciphertext

	for {
		length, err := readInt64(file)
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, 0, fmt.Errorf("error while reading the length: %v", err)
		}

		data := make([]byte, length)
		_, err = file.Read(data)
		if err != nil {
			return nil, 0, fmt.Errorf("error while reading the data: %v", err)
		}

		ciphertext := new(rlwe.Ciphertext)
		if err := ciphertext.UnmarshalBinary(data); err != nil {
			return nil, 0, fmt.Errorf("error while deserializing ciphertext: %v", err)
		}

		ciphertexts = append(ciphertexts, ciphertext)

		marker := make([]byte, 1)
		_, err = file.Read(marker)
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, 0, fmt.Errorf("error while reading separator marker: %v", err)
		}

		if marker[0] != 0xFF {
			return nil, 0, fmt.Errorf("invalid separator marker found")
		}

		// At this point check how much lines  there are left in the file
		currentPos, err := file.Seek(0, io.SeekCurrent)
		if err != nil {
			return nil, 0, fmt.Errorf("error getting current file position: %v", err)
		}

		endPos, err := file.Seek(0, io.SeekEnd)
		if err != nil {
			return nil, 0, fmt.Errorf("error getting end file position: %v", err)
		}

		// Check if there is only one line left (the nrPix)
		if endPos-currentPos <= 1 {
			break
		}

	}

	lastLine, err := readLastLineAsInt(file)
	if err != nil {
		return nil, 0, fmt.Errorf("error reading last line as integer: %v", err)
	}

	return ciphertexts, lastLine, nil
}

func readLastLineAsInt(file *os.File) (int, error) {
	_, err := file.Seek(0, io.SeekStart)
	if err != nil {
		return 0, fmt.Errorf("error resetting file pointer: %v", err)
	}

	var lastLine string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		lastLine = scanner.Text()
	}

	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("error reading file: %v", err)
	}

	lastLine = strings.TrimSpace(lastLine)
	number, err := strconv.Atoi(lastLine)
	if err != nil {
		return 0, fmt.Errorf("error converting last line to integer: %v", err)
	}

	return number, nil
}

func ValidatePath(path string) error {

	projectDir, err := filepath.Abs(".")
	if err != nil {
		return errors.New("error determining project directory")
	}

	absPath, err := filepath.Abs(path)
	if err != nil {
		return errors.New("error determining absolute file path")
	}

	if absPath != projectDir && !strings.HasPrefix(absPath, projectDir+string(os.PathSeparator)) {
		return errors.New("unauthorized file path access: path is outside the project directory")
	}

	return nil
}
