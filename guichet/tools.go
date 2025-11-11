package guichet

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
)

//Colors
const PURPLE = "\033[95m"
const CYAN = "\033[96m"
const DARKCYAN = "\033[36m"
const BLUE = "\033[94m"
const GREEN = "\033[32m"
const YELLOW = "\033[93m"
const RED = "\033[91m"
const BOLD = "\033[1m"
const UNDERLINE = "\033[4m"
const RESET = "\033[0m"

func CertInfo(cert_file string, host string, domain string) (*x509.Certificate, error) {

	if cert_file == "%!s(<nil>)" {
		cur_path, err := os.Getwd()
		if err != nil {
			log.Println(err)
		}
		cert_file = cur_path + "/" + host + "." + domain + ".crt"
	} 

	certPEM, err := os.ReadFile(cert_file)
	if err != nil {
		return nil, fmt.Errorf("Erreur de lecture du fichier: %v", err)
	}

	// Décoder le bloc PEM
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("Certificat PEM invalide ou introuvable")
	}

	// Parser le certificat X.509
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("Erreur lors du parsing du certificat: %v", err)
	}

	return cert, nil
}
