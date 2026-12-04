package protocols

import "os"

func fileExistsOS(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func readFileOS(path string) ([]byte, error) {
	return os.ReadFile(path)
}
