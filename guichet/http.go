package guichet

import (
	"fmt"
	"log"
	"os"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/http01"
	"github.com/go-acme/lego/v4/challenge/tlsalpn01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
	"github.com/syndtr/gocapability/capability"
)

func (a *Acme) ChallengeHTTP(config *lego.Config, user MyUser) {

	pid := os.Getpid()

	caps, err := capability.NewPid2(pid)
	if err != nil {
			log.Fatalf("Erreur lors de la récupération des capabilités: %v", err)
	}

	err = caps.Load()
	if err != nil {
			log.Fatalf("Erreur lors du chargement des capabilités: %v", err)
	}

	if !caps.Get(capability.EFFECTIVE, capability.CAP_NET_BIND_SERVICE) {
			log.Fatal("L'utilisateur n'a pas capabilité cap_net_bind_service, essayez en root.")
			os.Exit(1)
	}

	config.CADirURL = fmt.Sprintf("%v", a.getValue("acme_server"))
	config.Certificate.KeyType = certcrypto.RSA2048

	client, err := lego.NewClient(config)
	if err != nil {
		log.Fatal(err)
	}

	if ok := a.RunAction("run_before") ; ok {
			log.Println("Action de début terminé !")
	}

	http_provider := fmt.Sprintf("%s", a.getValue("provider"))

	switch http_provider {
		case "http":
			err = client.Challenge.SetHTTP01Provider(http01.NewProviderServer("", "80"))
			if err != nil {
				log.Fatal(err)
			}
		case "tls":
			err = client.Challenge.SetTLSALPN01Provider(tlsalpn01.NewProviderServer("", "443"))
			if err != nil {
				log.Fatal(err)
			}
		default:
			err = client.Challenge.SetHTTP01Provider(http01.NewProviderServer("", "80"))
			if err != nil {
				log.Fatal(err)
			}
	}

	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		panic(err)
	}

	user.Registration = reg

	req_fqdn := fmt.Sprintf("%s.%s", a.getValue("host"), a.getValue("domain"))

	request := certificate.ObtainRequest{
		Domains: []string{req_fqdn},
		Bundle:  true,
	}

	certificates, err := client.Certificate.Obtain(request)
	if err != nil {
		panic(err)
	}

	if ok := a.SaveCert(certificates.Certificate, certificates.PrivateKey) ; !ok {
		log.Fatal("Erreur lors de la sauvegarde des certificats !")
	}

	if ok := a.RunAction("run_after") ; ok {
			log.Println("Action de fin terminé !")
	}
}