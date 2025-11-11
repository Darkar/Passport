package guichet

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
	"github.com/pelletier/go-toml"
)

type Acme struct {
	Config *toml.Tree
	Profile string
	Force bool
	Debug bool
}

func Load(config *toml.Tree, profile string) Acme {

	return Acme{
		Config: config,
		Profile: profile,
	}
}

func (a *Acme) getValue(key string) interface{} {
	return a.Config.Get(a.Profile + "." + key)
}

func (a *Acme) checkConfig() (error) {

	check_key := []string{"host", "domain", "email", "challenge", "acme_server", "cert_file", "key_file"}

	for _,key := range check_key  {

		if a.getValue(key) == nil {
			return fmt.Errorf("La valeur '%s' est manquante dans le profil '%s'", key, a.Profile)
		} else if a.getValue(key) == "" {
			return fmt.Errorf("La valeur '%s' est vide dans le profil '%s'", key, a.Profile)
		}

	}

	return nil
}

type MyUser struct {
	Email        string
	Registration *registration.Resource
	key          crypto.PrivateKey
}

func (u *MyUser) GetEmail() string {
	return u.Email
}

func (u MyUser) GetRegistration() *registration.Resource {
	return u.Registration
}

func (u *MyUser) GetPrivateKey() crypto.PrivateKey {
	return u.key
}

func (a *Acme) Run()  {

	if err := a.checkConfig() ; err != nil{
		log.Fatal(err)
	}

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	myUser := MyUser{
		Email: fmt.Sprintf("%v", a.getValue("email")),
		key:   privateKey,
	}
	
	config := lego.NewConfig(&myUser)

	switch fmt.Sprintf("%v", a.getValue("challenge")) {
		case "dns":
			if renew, err := a.CheckRenew() ; renew{
				a.ChallengeDNS(config, myUser)
			} else {
				fmt.Println(err)
			}
		case "http":
			if renew, err := a.CheckRenew() ; renew{
				a.ChallengeHTTP(config, myUser)
			} else {
				fmt.Println(err)
			}
	}

}

func (a *Acme) CheckRenew() (bool, error) {

	var expiration time.Time
	var creation time.Time

	domain := fmt.Sprintf("%s", a.getValue("domain"))
	host := fmt.Sprintf("%s", a.getValue("host"))
	cert_file := fmt.Sprintf("%s", a.getValue("cert_file"))
	renew_limit := float64(80)

	if certinfo,_ := CertInfo(cert_file, host, domain) ; certinfo != nil {
		expiration =  certinfo.NotAfter
		creation = certinfo.NotBefore
	} else {
		return true,nil
	}

	now := time.Now()

	total := expiration.Sub(creation).Seconds()
	elapsed := now.Sub(creation).Seconds()

	percentage := (elapsed / total) * 100

	renewDate := creation.Add(time.Duration(float64(renew_limit / 100)  * total) * time.Second)

	if percentage >= renew_limit || a.Force {
		return true,nil
	}

	return false,fmt.Errorf("Le renouvellement du certificat n'est pas disponible avant le %v", renewDate.Local().Format("02/01/2006 à 15:05:01"))
}

func (a *Acme) SaveCert(certificate []byte, privkey []byte) bool {

	cert_file := fmt.Sprintf("%s", a.getValue("cert_file"))
	key_file := fmt.Sprintf("%s", a.getValue("key_file"))

	err_cert := os.WriteFile(cert_file , certificate, 0600)

	if err_cert != nil {
			log.Fatal(err_cert)
			return false
	}

	err_key := os.WriteFile(key_file, privkey, 0600)

	if err_key != nil {
			log.Fatal(err_key)
			return  false
	}

	return true
}

func (a *Acme) RunAction(action_type string) bool {

	action := fmt.Sprintf("%s", a.getValue(action_type))

	switch action {
		case "run_before":
			action = ""
		case "run_after":
			action = ""
		
	}

	if action != "%!s(<nil>)" {

		strings.Split(action, " ")

		cmd := exec.Command("bash", "-c", action)

		err := cmd.Run()

		if err != nil {
				log.Fatal(err)
				return false
		}
	}

	return  true
}

