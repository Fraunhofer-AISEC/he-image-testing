// SPDX-FileCopyrightText: 2025 Fraunhofer AISEC <https://aisec.fraunhofer.de>
//
// SPDX-License-Identifier: Apache-2.0

package fhe

import (
	"math/big"

	"github.com/tuneinsight/lattigo/v6/circuits/ckks/bootstrapping"
	"github.com/tuneinsight/lattigo/v6/circuits/ckks/polynomial"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
	"github.com/tuneinsight/lattigo/v6/utils"
	"github.com/tuneinsight/lattigo/v6/utils/bignum"
)

type FHEProxy struct {
	Params    ckks.Parameters
	BtpParams bootstrapping.Parameters

	Encryptor    rlwe.Encryptor
	Decryptor    rlwe.Decryptor
	Evaluator    ckks.Evaluator
	BtpEvaluator bootstrapping.Evaluator
	Encoder      ckks.Encoder

	SecretKey     rlwe.SecretKey
	PublicKey     rlwe.PublicKey
	EvaluationKey rlwe.MemEvaluationKeySet
	BtpEvalKeys   bootstrapping.EvaluationKeys
}

func FheProxyForHistogram(nrPixel int) FHEProxy {
	CKKSComplexParamsN14QP431 := ckks.ParametersLiteral{
		LogN:            13,
		LogQ:            []int{55, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28},
		LogP:            []int{61},
		LogDefaultScale: 28,
	}
	var err error
	params, err := ckks.NewParametersFromLiteral(CKKSComplexParamsN14QP431)
	if err != nil {
		panic(err)
	}

	// Scheme context and keys
	kgen := rlwe.NewKeyGenerator(params)

	sk := kgen.GenSecretKeyNew()
	pk := kgen.GenPublicKeyNew(sk)
	rlk := kgen.GenRelinearizationKeyNew(sk)

	galEls := params.GaloisElementsForInnerSum(1, nrPixel)
	galEls = append(galEls, params.GaloisElementForRotation(-256))

	evk := rlwe.NewMemEvaluationKeySet(rlk, kgen.GenGaloisKeysNew(galEls, sk)...)

	Encoder := ckks.NewEncoder(params)
	Encryptor := rlwe.NewEncryptor(params, pk)
	Decryptor := ckks.NewDecryptor(params, sk)
	Evaluator := ckks.NewEvaluator(params, evk)

	return FHEProxy{params, bootstrapping.Parameters{}, *Encryptor, *Decryptor, *Evaluator, bootstrapping.Evaluator{}, *Encoder, *sk, *pk, *evk, bootstrapping.EvaluationKeys{}}
}

func FheProxyForKsTest() FHEProxy {
	CKKSComplexParamsN14QP431 := ckks.ParametersLiteral{
		LogN:            15,
		LogQ:            []int{55, 43, 43, 43, 43, 43, 43, 43, 43, 43, 43, 43, 43, 43, 43},
		LogP:            []int{61},
		LogDefaultScale: 43,
	}
	var err error
	params, err := ckks.NewParametersFromLiteral(CKKSComplexParamsN14QP431)
	if err != nil {
		panic(err)
	}

	btpParametersLit := bootstrapping.ParametersLiteral{
		LogN: utils.Pointy(params.LogN()),
		LogP: []int{61, 61, 61},
		Xs:   params.Xs(),
	}
	btpParameters, _ := bootstrapping.NewParametersFromLiteral(params, btpParametersLit)

	kgen := rlwe.NewKeyGenerator(params)

	sk := kgen.GenSecretKeyNew()
	pk := kgen.GenPublicKeyNew(sk)
	rlk := kgen.GenRelinearizationKeyNew(sk)

	galEls := params.GaloisElementsForInnerSum(1, 16)
	galEls = append(galEls, params.GaloisElementsForInnerSum(16, 16)...)

	evk := rlwe.NewMemEvaluationKeySet(rlk, kgen.GenGaloisKeysNew(galEls, sk)...)

	btpEvalKeys, _, _ := btpParameters.GenEvaluationKeys(sk)
	btpEvaluator, err := bootstrapping.NewEvaluator(btpParameters, btpEvalKeys)
	if err != nil {
		panic(err)
	}

	return FHEProxy{params, btpParameters, rlwe.Encryptor{}, rlwe.Decryptor{}, ckks.Evaluator{}, *btpEvaluator, ckks.Encoder{}, *sk, *pk, *evk, *btpEvalKeys}
}

// Input: An array of Pixel as a Ciphertext and the total number of pixels
// Output: An Cumulative Array of size 255
// Idea:
// - Divide array with 256
// - Create an array output
// for i in [0, 256]
// - Evaluate a poly for x < 1/256
// - Calculate InnerSum
// - InnerSum = InnerSum * [1,0,0,...]
// - output = output + InnerSum
// - shift output by -1
// - Sub Output by -1
// End For
// shift output by 255

func (fp FHEProxy) CreateHistogram(ct *rlwe.Ciphertext, nrPixel int) *rlwe.Ciphertext {
	one := make([]float64, fp.Params.MaxSlots())
	one[0] = 1.0
	for i := 1; i < fp.Params.MaxSlots(); i++ {
		one[i] = 0.0
	}
	if err := fp.Evaluator.MulRelin(ct, 1.0/256, ct); err != nil {
		panic(err)
	}
	if err := fp.Evaluator.Rescale(ct, ct); err != nil {
		panic(err)
	}
	output := ckks.NewCiphertext(fp.Params, 1, fp.Params.MaxLevel())

	polyEval := polynomial.NewEvaluator(fp.Params, &fp.Evaluator)

	nodes := 1600
	K := 1
	interval := bignum.Interval{
		Nodes: nodes,
		A:     *bignum.NewFloat(-K, fp.Params.EncodingPrecision()),
		B:     *bignum.NewFloat(K, fp.Params.EncodingPrecision()),
	}

	eqZeroApprox := bignum.ChebyshevApproximation(lZero, interval)

	for range 256 {

		intermediateCt, err := polyEval.Evaluate(ct, eqZeroApprox, fp.Params.DefaultScale())
		if err != nil {
			panic(err)
		}

		if err = fp.Evaluator.InnerSum(intermediateCt, 1, nrPixel, intermediateCt); err != nil {
			panic(err)
		}

		if err = fp.Evaluator.MulRelin(intermediateCt, one, intermediateCt); err != nil {
			panic(err)
		}

		if err := fp.Evaluator.Rescale(intermediateCt, intermediateCt); err != nil {
			panic(err)
		}

		if err = fp.Evaluator.Add(intermediateCt, output, output); err != nil {
			panic(err)
		}

		if err = fp.Evaluator.Rotate(output, 1, output); err != nil {
			panic(err)
		}

		if err = fp.Evaluator.Sub(ct, 1.0/256, ct); err != nil {
			panic(err)
		}
	}
	if err := fp.Evaluator.Rotate(output, -256, output); err != nil {
		panic(err)
	}
	return output
}

func (fp FHEProxy) EvaluateKsTest(ct1 *rlwe.Ciphertext, ct2 *rlwe.Ciphertext, n *rlwe.Ciphertext, m *rlwe.Ciphertext, n_inv *rlwe.Ciphertext, m_inv *rlwe.Ciphertext) *rlwe.Ciphertext {

	nodes := 1023
	interval := bignum.Interval{
		Nodes: nodes,
		A:     *bignum.NewFloat(-1, fp.Params.EncodingPrecision()),
		B:     *bignum.NewFloat(1, fp.Params.EncodingPrecision()),
	}

	abbsApprox := bignum.ChebyshevApproximation(func_absolute, interval)
	step_functionApprox := bignum.ChebyshevApproximation(gZero, interval)

	polyEval := polynomial.NewEvaluator(fp.Params, &fp.Evaluator)

	D, err := fp.Evaluator.SubNew(ct1, ct2)
	if err != nil {
		panic(err)
	}

	if D, err = polyEval.Evaluate(D, abbsApprox, fp.Params.DefaultScale()); err != nil {
		panic(err)
	}

	D, err = fp.BtpEvaluator.Bootstrap(D)
	if err != nil {
		panic(err)
	}

	c_alpha := 1.358 * 1.358
	nPlusM, err := fp.Evaluator.AddNew(n, m)
	if err != nil {
		panic(err)
	}
	nTimesM, err := fp.Evaluator.MulRelinNew(n, m)
	if err != nil {
		panic(err)
	}
	n_invTimesM_inv, err := fp.Evaluator.MulRelinNew(n_inv, m_inv)
	if err != nil {
		panic(err)
	}
	if err = fp.Evaluator.Rescale(nTimesM, nTimesM); err != nil {
		panic(err)
	}
	if err = fp.Evaluator.Rescale(n_invTimesM_inv, n_invTimesM_inv); err != nil {
		panic(err)
	}
	if err = fp.Evaluator.MulRelin(D, D, D); err != nil {
		panic(err)
	}
	if err = fp.Evaluator.Rescale(D, D); err != nil {
		panic(err)
	}
	DsqTimesNM, err := fp.Evaluator.MulRelinNew(D, nTimesM)
	if err != nil {
		panic(err)
	}
	if err = fp.Evaluator.Rescale(DsqTimesNM, DsqTimesNM); err != nil {
		panic(err)
	}

	c_alphaNPlusM, err := fp.Evaluator.MulNew(nPlusM, c_alpha)
	if err != nil {
		panic(err)
	}

	threshold, err := fp.Evaluator.SubNew(DsqTimesNM, c_alphaNPlusM)
	if err != nil {
		panic(err)
	}

	if err = fp.Evaluator.Rescale(threshold, threshold); err != nil {
		panic(err)
	}

	if err = fp.Evaluator.MulRelin(threshold, n_invTimesM_inv, threshold); err != nil {
		panic(err)
	}

	if err = fp.Evaluator.Rescale(threshold, threshold); err != nil {
		panic(err)
	}

	threshold, err = polyEval.Evaluate(threshold, step_functionApprox, fp.Params.DefaultScale())
	if err != nil {
		panic(err)
	}

	threshold, err = fp.BtpEvaluator.Bootstrap(threshold)
	if err != nil {
		panic(err)
	}

	or_gate := func(a, b, c *rlwe.Ciphertext) (err error) {
		aplusb, err := fp.Evaluator.AddNew(a, b)
		if err != nil {
			panic(err)
		}
		ab, err := fp.Evaluator.MulRelinNew(a, b)
		if err != nil {
			panic(err)
		}
		err = fp.Evaluator.Rescale(ab, ab)
		if err != nil {
			panic(err)
		}
		err = fp.Evaluator.Sub(aplusb, ab, c)
		if err != nil {
			panic(err)
		}
		return err
	}

	if err = fp.Evaluator.InnerFunction(threshold, 16, 16, or_gate, threshold); err != nil {
		panic(err)
	}

	err = fp.Evaluator.Sub(threshold, 0.5, threshold)
	if err != nil {
		panic(err)
	}

	threshold, err = fp.BtpEvaluator.Bootstrap(threshold)
	if err != nil {
		panic(err)
	}

	threshold, err = polyEval.Evaluate(threshold, step_functionApprox, fp.Params.DefaultScale())
	if err != nil {
		panic(err)
	}

	if err = fp.Evaluator.InnerFunction(threshold, 1, 16, or_gate, threshold); err != nil {
		panic(err)
	}

	return threshold

}

func lZero(x *big.Float) (y *big.Float) {

	f64 := func(x float64) float64 {
		if x <= 1.0/256 {
			return 1
		} else {
			return 0
		}
	}

	xF64, _ := x.Float64()
	return new(big.Float).SetPrec(x.Prec()).SetFloat64(f64(xF64))
}

func gZero(x *big.Float) (y *big.Float) {

	f64 := func(x float64) float64 {
		if x >= 0.0 {
			return 1
		} else {
			return 0
		}
	}

	xF64, _ := x.Float64()
	return new(big.Float).SetPrec(x.Prec()).SetFloat64(f64(xF64))
}

func func_absolute(x *big.Float) (y *big.Float) {

	f64 := func(x float64) float64 {
		if x >= 0.0 {
			return x
		} else {
			return -x
		}
	}

	xF64, _ := x.Float64()
	return new(big.Float).SetPrec(x.Prec()).SetFloat64(f64(xF64))
}

func Decrypt(params ckks.Parameters, encoder *ckks.Encoder, decryptor *rlwe.Decryptor, ciphertext *rlwe.Ciphertext) []float64 {
	plaintext := decryptor.DecryptNew(ciphertext)

	return Decode(params, encoder, plaintext)
}

func Decode(params ckks.Parameters, encoder *ckks.Encoder, plaintext *rlwe.Plaintext) []float64 {
	result := make([]float64, params.MaxSlots())
	if err := encoder.Decode(plaintext, result); err != nil {
		panic(err)
	}
	return result
}

func Encrypt(params ckks.Parameters, encoder *ckks.Encoder, encryptor *rlwe.Encryptor, message []float64) *rlwe.Ciphertext {
	plaintext := ckks.NewPlaintext(params, params.MaxLevel())

	if err := encoder.Encode(message, plaintext); err != nil {
		panic(err)
	}

	ciphertext, err := encryptor.EncryptNew(plaintext)
	if err != nil {
		panic(err)
	}
	return ciphertext
}
