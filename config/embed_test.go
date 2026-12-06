package config

import "testing"

func TestBrandJSONReturnsACopy(t *testing.T) {
	first := BrandJSON()
	if len(first) == 0 {
		t.Fatal("embedded brand config is empty")
	}
	first[0] = 'x'
	second := BrandJSON()
	if second[0] == 'x' {
		t.Fatal("BrandJSON returned shared mutable storage")
	}
}
