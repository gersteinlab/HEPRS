package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/tuneinsight/lattigo/v3/ckks"
)

func TestBatchSizeDoesNotChangeModelOutput(t *testing.T) {
	const n_sample = 50
	geno, err := filepath.Abs("example_data/genotype_10kSNP_50individual.csv")
	if err != nil {
		t.Fatal(err)
	}
	coef, err := filepath.Abs("example_data/beta_10kSNP_phenotype0.csv")
	if err != nil {
		t.Fatal(err)
	}
	params, err := ckks.NewParametersFromLiteral(ckks.PN13QP202pq)
	if err != nil {
		t.Fatal(err)
	}

	start_dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(start_dir)

	dir := t.TempDir()
	rlk, rot_keys, params, pk, _, max_level, N_SAMPLE := Encrypt_input(geno, params, dir, n_sample, 7)
	Encrypt_model(pk, params, coef, max_level, dir)

	var want []byte
	for _, batch := range []int{n_sample, 7, 1} {
		Run_model_encrypt(N_SAMPLE, 1, params, rlk, rot_keys, "coef_data_encrypt", "x_data_encrypt", "model_output_encrypt", batch)
		got, err := os.ReadFile("model_output_encrypt/data_byte")
		if err != nil {
			t.Fatal(err)
		}
		if want == nil {
			want = got
		}
		if !bytes.Equal(got, want) {
			t.Errorf("batch %d: encrypted model output differs from batch %d", batch, n_sample)
		}
	}
}
