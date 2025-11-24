package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// KeyVault handles secure storage and retrieval of private keys
// Uses AES-256-GCM for encryption at rest
type KeyVault struct {
	masterKey []byte // AES-256 key (32 bytes)
}

// NewKeyVault creates a new KeyVault instance
// The master key should be stored securely (e.g., environment variable, secrets manager)
func NewKeyVault(masterKeyBase64 string) (*KeyVault, error) {
	if masterKeyBase64 == "" {
		return nil, fmt.Errorf("master key is required")
	}

	masterKey, err := base64.StdEncoding.DecodeString(masterKeyBase64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode master key: %w", err)
	}

	if len(masterKey) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes (AES-256), got %d bytes", len(masterKey))
	}

	return &KeyVault{
		masterKey: masterKey,
	}, nil
}

// NewKeyVaultFromEnv creates a KeyVault using a master key from environment variable
// If not set, it will try to load from a persistent file, or generate a new one for development
func NewKeyVaultFromEnv() (*KeyVault, error) {
	masterKeyBase64 := os.Getenv("KEYVAULT_MASTER_KEY")

	if masterKeyBase64 == "" {
		// Try to load from persistent file (for development)
		keyFile := ".keyvault_master_key"
		if keyData, err := os.ReadFile(keyFile); err == nil {
			masterKeyBase64 = string(keyData)
			// Trim whitespace and verify it's valid base64 by trying to decode
			if _, err := base64.StdEncoding.DecodeString(masterKeyBase64); err != nil {
				fmt.Printf("❌ [KeyVault] Invalid base64 in key file, generating new key\n")
				masterKeyBase64 = "" // Force regeneration
			} else {
				fmt.Printf("✅ [KeyVault] Loaded master key from persistent file: %s\n", keyFile)
				fmt.Printf("   ⚠️  This file should be added to .gitignore and kept secure!\n")
			}
		}

		if masterKeyBase64 == "" {
			// Generate a new master key if not set (for development only)
			fmt.Println("")
			fmt.Println("⚠️  ⚠️  ⚠️  WARNING: KEYVAULT_MASTER_KEY not set! ⚠️  ⚠️  ⚠️")
			fmt.Println("   Generating NEW master key - this will break decryption of existing agents!")
			fmt.Println("   Existing agents' SDKs will NOT be downloadable until you set the correct key.")
			fmt.Println("")

			masterKey := make([]byte, 32)
			if _, err := rand.Read(masterKey); err != nil {
				return nil, fmt.Errorf("failed to generate master key: %w", err)
			}
			masterKeyBase64 = base64.StdEncoding.EncodeToString(masterKey)

			// Save to file for persistence (development only)
			if err := os.WriteFile(keyFile, []byte(masterKeyBase64), 0600); err != nil {
				fmt.Printf("⚠️  Failed to save master key to file: %v\n", err)
				fmt.Printf("⚠️  You MUST save this key manually or set KEYVAULT_MASTER_KEY env variable!\n")
			} else {
				absPath, _ := filepath.Abs(keyFile)
				fmt.Printf("✅ Generated and saved master key to: %s\n", absPath)
				fmt.Printf("   ⚠️  Add this file to .gitignore: echo '%s' >> .gitignore\n", keyFile)
			}

			fmt.Printf("")
			fmt.Printf("🔑 Generated master key (SAVE THIS):\n")
			fmt.Printf("   KEYVAULT_MASTER_KEY=%s\n", masterKeyBase64)
			fmt.Printf("")
			fmt.Printf("📝 To fix existing agents, add to .env file:\n")
			fmt.Printf("   KEYVAULT_MASTER_KEY=%s\n", masterKeyBase64)
			fmt.Println("")
		}
	} else {
		fmt.Printf("✅ [KeyVault] Using master key from KEYVAULT_MASTER_KEY environment variable\n")
	}

	return NewKeyVault(masterKeyBase64)
}

// EncryptPrivateKey encrypts a private key using AES-256-GCM
func (kv *KeyVault) EncryptPrivateKey(privateKeyBase64 string) (string, error) {
	block, err := aes.NewCipher(kv.masterKey)
	if err != nil {
		return "", fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("failed to create GCM: %w", err)
	}

	// Generate a random nonce
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("failed to generate nonce: %w", err)
	}

	// Encrypt the private key
	plaintext := []byte(privateKeyBase64)
	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)

	// Return base64-encoded encrypted data
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptPrivateKey decrypts an encrypted private key
func (kv *KeyVault) DecryptPrivateKey(encryptedPrivateKey string) (string, error) {
	fmt.Printf("🔐 [KeyVault.DecryptPrivateKey] Starting decryption process\n")
	fmt.Printf("   - Encrypted key length: %d\n", len(encryptedPrivateKey))

	// Check master key
	if kv.masterKey == nil {
		fmt.Printf("❌ [KeyVault.DecryptPrivateKey] Master key is nil\n")
		return "", fmt.Errorf("master key not initialized")
	}
	fmt.Printf("   - Master key length: %d bytes\n", len(kv.masterKey))

	// Step 1: Create cipher
	fmt.Printf("   - Step 1: Creating AES cipher...\n")
	block, err := aes.NewCipher(kv.masterKey)
	if err != nil {
		fmt.Printf("❌ [KeyVault.DecryptPrivateKey] Failed to create cipher: %v\n", err)
		return "", fmt.Errorf("failed to create cipher: %w", err)
	}
	fmt.Printf("   ✅ AES cipher created successfully\n")

	// Step 2: Create GCM
	fmt.Printf("   - Step 2: Creating GCM...\n")
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		fmt.Printf("❌ [KeyVault.DecryptPrivateKey] Failed to create GCM: %v\n", err)
		return "", fmt.Errorf("failed to create GCM: %w", err)
	}
	nonceSize := gcm.NonceSize()
	fmt.Printf("   ✅ GCM created successfully (nonce size: %d bytes)\n", nonceSize)

	// Step 3: Decode base64
	fmt.Printf("   - Step 3: Decoding base64 ciphertext...\n")
	if encryptedPrivateKey == "" {
		fmt.Printf("❌ [KeyVault.DecryptPrivateKey] Encrypted private key is empty\n")
		return "", fmt.Errorf("encrypted private key is empty")
	}

	ciphertext, err := base64.StdEncoding.DecodeString(encryptedPrivateKey)
	if err != nil {
		fmt.Printf("❌ [KeyVault.DecryptPrivateKey] Failed to decode base64:\n")
		fmt.Printf("      - Input length: %d\n", len(encryptedPrivateKey))
		fmt.Printf("      - Input prefix: %s\n",
			func() string {
				if len(encryptedPrivateKey) > 50 {
					return encryptedPrivateKey[:50] + "..."
				}
				return encryptedPrivateKey
			}())
		fmt.Printf("      - Error: %v\n", err)
		return "", fmt.Errorf("failed to decode ciphertext: %w", err)
	}
	fmt.Printf("   ✅ Base64 decoded successfully (ciphertext length: %d bytes)\n", len(ciphertext))

	// Step 4: Extract nonce
	fmt.Printf("   - Step 4: Extracting nonce...\n")
	if len(ciphertext) < nonceSize {
		fmt.Printf("❌ [KeyVault.DecryptPrivateKey] Ciphertext too short:\n")
		fmt.Printf("      - Ciphertext length: %d bytes\n", len(ciphertext))
		fmt.Printf("      - Required nonce size: %d bytes\n", nonceSize)
		fmt.Printf("      - Missing: %d bytes\n", nonceSize-len(ciphertext))
		return "", fmt.Errorf("ciphertext too short: got %d bytes, need at least %d bytes", len(ciphertext), nonceSize)
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	fmt.Printf("   ✅ Nonce extracted (nonce: %d bytes, remaining ciphertext: %d bytes)\n",
		len(nonce), len(ciphertext))

	// Step 5: Decrypt
	fmt.Printf("   - Step 5: Decrypting with GCM...\n")
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		fmt.Printf("❌ [KeyVault.DecryptPrivateKey] GCM decryption failed:\n")
		fmt.Printf("      - Nonce length: %d bytes\n", len(nonce))
		fmt.Printf("      - Ciphertext length: %d bytes\n", len(ciphertext))
		fmt.Printf("      - Error: %v\n", err)
		fmt.Printf("      - Error type: %T\n", err)
		fmt.Printf("      - Possible causes:\n")
		fmt.Printf("        1. Master key mismatch (different KEYVAULT_MASTER_KEY)\n")
		fmt.Printf("        2. Corrupted encrypted data\n")
		fmt.Printf("        3. Data encrypted with different master key\n")
		return "", fmt.Errorf("failed to decrypt: %w", err)
	}

	fmt.Printf("   ✅ Decryption successful (plaintext length: %d bytes)\n", len(plaintext))
	return string(plaintext), nil
}

// RotatePrivateKey decrypts with old key, re-encrypts with new key
func (kv *KeyVault) RotatePrivateKey(encryptedPrivateKey string, newMasterKeyBase64 string) (string, error) {
	// Decrypt with current master key
	privateKeyBase64, err := kv.DecryptPrivateKey(encryptedPrivateKey)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt with old key: %w", err)
	}

	// Create new vault with new master key
	newVault, err := NewKeyVault(newMasterKeyBase64)
	if err != nil {
		return "", fmt.Errorf("failed to create new vault: %w", err)
	}

	// Encrypt with new master key
	newEncrypted, err := newVault.EncryptPrivateKey(privateKeyBase64)
	if err != nil {
		return "", fmt.Errorf("failed to encrypt with new key: %w", err)
	}

	return newEncrypted, nil
}
