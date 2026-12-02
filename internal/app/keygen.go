package app

import (
	"errors"
	"fmt"
	"strings"

	"agj/internal/recovery"
)

var turkishI = strings.NewReplacer("İ", "i", "I", "i", "ı", "i")

func normWord(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(turkishI.Replace(s))), "")
}

// genKey yeni kurtarma anahtarı üretir ve açık anahtarı kaydeder.
func (a *App) genKey() error {
	if _, err := recovery.LoadPub(a.ExeDir); !errors.Is(err, recovery.ErrNoPubFile) {
		ok, err := a.Con.ConfirmWord("Kurtarma anahtarı zaten var. Üzerine yazmak için evet yazın: ", "evet")
		if err != nil {
			return err
		}
		if !ok {
			a.Con.Println("İptal edildi.")
			return nil
		}
	}
	entropy, err := recovery.NewEntropy()
	if err != nil {
		return err
	}
	words := recovery.EntropyToWords(entropy)
	a.Con.Println()
	a.Con.Println("Kurtarma cümleniz (12 kelime). Kâğıda sırayla, numaralarıyla yazın;")
	a.Con.Println("fotoğrafını çekmeyin, telefona ya da buluta kaydetmeyin:")
	a.Con.Println()
	for i, w := range words {
		a.Con.Printf("%d. %s\n", i+1, w)
	}
	a.Con.Println()
	idx, err := recovery.RandomIndexes(12, 3)
	if err != nil {
		return err
	}
	for _, i := range idx {
		line, err := a.Con.ReadLine(fmt.Sprintf("%d. kelime: ", i+1))
		if err != nil {
			return err
		}
		if normWord(line) != words[i] {
			a.Con.Println("Kelimeler eşleşmedi, anahtar kaydedilmedi.")
			return nil
		}
	}
	priv, err := recovery.DeriveKeyPair(entropy)
	if err != nil {
		return err
	}
	pub := recovery.PublicBytes(priv)
	if err := recovery.SavePub(a.ExeDir, pub); err != nil {
		return err
	}
	a.Con.Println("Kurtarma anahtarı kaydedildi.")
	a.Con.Printf("Parmak izi: %s  Bunu da kâğıda yazın.\n", recovery.Fingerprint(pub))
	return nil
}
