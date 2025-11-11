package guichet

import (
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/pdns"
	"github.com/go-acme/lego/v4/registration"
)

func (a *Acme) LoadProviderDNS(name string) (challenge.Provider, error) {
	switch name {
		case "powerdns":
				os.Setenv("PDNS_TTL", "30")
				return pdns.NewDNSProvider()
		case "cloudflare":
				return cloudflare.NewDNSProvider()
		default:
				return nil, fmt.Errorf("Provider DNS %s non supporté", name)
	}
}

func (a *Acme) ChallengeDNS(config *lego.Config, user MyUser) {

	config.CADirURL = fmt.Sprintf("%v", a.getValue("acme_server"))
	config.Certificate.KeyType = certcrypto.RSA2048

	client, err := lego.NewClient(config)
	if err != nil {
		log.Fatal(err)
	}

	if raw := fmt.Sprintf("%v", a.getValue("venv")); raw != "" {
		lines := strings.Split(raw, "\n") 

		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line != "" {
				parts := strings.SplitN(line, "=", 2)
				key := strings.TrimSpace(parts[0])
				value := strings.TrimSpace(parts[1])
				os.Setenv(key,value)
			}
		}
	}

	if ok := a.RunAction("run_before") ; ok {
			log.Println("Action de début terminé !")
	}

	provider, err := a.LoadProviderDNS(fmt.Sprintf("%v", a.getValue("provider")))

	if err != nil {
			log.Fatal(err)
	}

	err = client.Challenge.SetDNS01Provider(provider)
	if err != nil {
			log.Fatal(err)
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