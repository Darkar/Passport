package guichet

import (
	"fmt"
	"log"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/pelletier/go-toml"
	"golang.org/x/sys/unix"
)

// Affiche la liste des fichiers de configuration
func ShowList() {

	files := configList()

	fmt.Printf("%v%-20v %-30v %-20v %-30v %-20v %-20v %-20v%v\n", BLUE, "Profil", "FQDN", "Challenge", "Configuration", "Provider", "Email", "Expiration", RESET)

	for _, v := range files {
		configuration := strings.Split(v, "/config.d/")

		data, _ := os.ReadFile(v)

		re := regexp.MustCompile(`(?m)^\s*(\[\[?.+?\]?\])\s*$`)

    matches := re.FindAllStringSubmatch(string(data), -1)

		for _, match := range matches {
			var cert string

			tree,_ := toml.LoadFile(v)
			profil := strings.Trim(match[1], "[]")

			domain := fmt.Sprintf("%s", tree.Get(profil + ".domain"))
			host := fmt.Sprintf("%s", tree.Get(profil + ".host"))
			cert_file := fmt.Sprintf("%s", tree.Get(profil + ".cert_file"))

			fqdn := fmt.Sprintf("%v.%v", host, domain)
			challenge := tree.Get(profil + ".challenge")
			provider := tree.Get(profil + ".provider")
			email := tree.Get(profil + ".email")

			if certinfo,_ := CertInfo(cert_file, host, domain) ; certinfo != nil {
				cert = fmt.Sprintf("%v", certinfo.NotAfter.Local().Format("02/01/2006 15:04"))
			} else {
				cert = "Non présent"
			}
      fmt.Printf("%-20v %-30v %-20v %-30v %-20v %-20v %-20v\n", profil,  fqdn, challenge, configuration[len(configuration)-1], provider, email, cert)
    }

	}
	
}

// Récupère la liste des fichiers de configurations
func configList() []string {

	cur_path, err := os.Getwd()
	if err != nil {
		log.Println(err)
	}

	var config_path string 

	if etc_access, err := os.Stat("/etc/"); err == nil {
		if err := os.Mkdir(path.Join(cur_path, "/config.d/"), 0755); err == nil {
		}
		config_path = path.Join(cur_path, "/config.d")
	} else if unix.Access(etc_access.Name(), unix.W_OK) == nil{
		if err := os.Mkdir("/etc/passport/config.d/", 0755); err != nil {
			config_path = "/etc/passport/config.d/"
		}
	}

	if unix.Access("/etc/", unix.W_OK) == nil {
		if _, err := os.Stat("/etc/passport/config.d/"); err != nil {
			if err := os.Mkdir("/etc/passport/config.d/", 0755); err != nil {
				log.Fatalf("Impossible de créer le dossier de configuration : /etc/passport/config.d/")
			}
		} else {
			config_path = "/etc/passport/config.d/"
		}
	} else {
		if _, err := os.Stat(path.Join(cur_path, "/config.d/")); err != nil {
			if err := os.Mkdir(path.Join(cur_path, "/config.d/"), 0755); err != nil {
				log.Fatalf("Impossible de créer le dossier de configuration : %v", path.Join(cur_path, "/config.d/"))
			}
		} else {
			config_path = path.Join(cur_path, "/config.d/")
		}
	}

	confFiles := make([]string, 0)
	
	e := filepath.Walk(config_path, func(path string, f os.FileInfo, err error) error {

		if f.IsDir() == false {
			confFiles = append(confFiles, path)
		}
		return err
	})

	if e != nil {
		panic(e)
	}

	var files []string
	for _, v := range confFiles {
		files = append(files, v)
	}
	return files
}

// Trouve le profil parmis les fichier de configuration
func findProfile(profile string) string {

	config_list := configList()

	if config_list == nil {
		log.Fatal("Aucune configuration trouvé !")
	}

	for config := range config_list {
		
		tree,_ := toml.LoadFile(config_list[config])

		if tree.Get(profile) != nil {
			return config_list[config]
		}

	}

	return ""
}

// Récupère les informations d'un profil
func GetProfile(profile string) *toml.Tree{

	var tree *toml.Tree

	if config := findProfile(profile); config == "" {
		fmt.Println("Aucun profil correspondant !")
		os.Exit(1)
	} else {
		tree,_ = toml.LoadFile(config)
	}

	return  tree

}
