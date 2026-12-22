package app.dodoplus.data

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class KeystoreCredentialVault {
    private val alias = "app.dodoplus.profiles.v1"
    private val store by lazy { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }

    private fun key(): SecretKey {
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        // AndroidKeyStore selects the available security level, including software in containers.
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build())
            generateKey()
        }
    }

    fun seal(profileId: String, text: String): ByteArray = Cipher.getInstance("AES/GCM/NoPadding").run {
        init(Cipher.ENCRYPT_MODE, key())
        updateAAD(profileId.toByteArray())
        check(iv.size == 12)
        iv + doFinal(text.toByteArray())
    }

    fun open(profileId: String, bytes: ByteArray): String = Cipher.getInstance("AES/GCM/NoPadding").run {
        require(bytes.size >= 28)
        init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes, 0, 12))
        updateAAD(profileId.toByteArray())
        doFinal(bytes, 12, bytes.size - 12).decodeToString()
    }

    fun clear() = store.deleteEntry(alias)
}
