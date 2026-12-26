package org.burdilets.app

import android.content.Intent
import android.os.Bundle
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.FileProvider
import com.google.android.material.button.MaterialButton
import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {
    private val executor = Executors.newSingleThreadExecutor()
    private var generatedConfig: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        val status = findViewById<TextView>(R.id.statusText)
        val generate = findViewById<MaterialButton>(R.id.generateButton)
        val share = findViewById<MaterialButton>(R.id.shareButton)

        generate.setOnClickListener {
            generate.isEnabled = false
            status.text = "Регистрируем устройство и создаём ключи..."
            executor.execute {
                try {
                    val config = generateWarpConfig()
                    generatedConfig = config
                    runOnUiThread {
                        status.text = "Конфигурация готова"
                        share.isEnabled = true
                        generate.isEnabled = true
                    }
                } catch (error: Exception) {
                    runOnUiThread {
                        status.text = "Ошибка: ${error.message ?: "не удалось создать конфигурацию"}"
                        generate.isEnabled = true
                    }
                }
            }
        }

        share.isEnabled = false
        share.setOnClickListener {
            val config = generatedConfig ?: return@setOnClickListener
            val dir = File(cacheDir, "configs").apply { mkdirs() }
            val file = File(dir, "burdilets-warp.conf").apply {
                writeText(config, StandardCharsets.UTF_8)
            }
            val uri = FileProvider.getUriForFile(
                this,
                "org.burdilets.app.fileprovider",
                file
            )
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "application/x-wireguard-profile"
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(intent, "Поделиться конфигурацией"))
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        executor.shutdown()
    }

    private fun generateWarpConfig(): String {
        val keyPair = generateKeyPair()
        val privateParameters = keyPair.private as X25519PrivateKeyParameters
        val publicParameters = keyPair.public as X25519PublicKeyParameters
        val privateBytes = ByteArray(privateParameters.encodedLength())
        privateParameters.encode(privateBytes, 0)
        val publicBytes = ByteArray(publicParameters.encodedLength())
        publicParameters.encode(publicBytes, 0)
        val privateKey = Base64.getEncoder().encodeToString(privateBytes)
        val publicKey = Base64.getEncoder().encodeToString(publicBytes)

        val body = JSONObject()
            .put("key", publicKey)
            .put("install_id", "")
            .put("fcm_token", "")
            .put("tos", SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
                .apply { timeZone = TimeZone.getTimeZone("UTC") }
                .format(Date()))
            .put("type", "Android")
            .put("model", "Android")
            .put("locale", "ru-RU")
            .toString()

        val url = URL("https://api.cloudflareclient.com/v0a2158/reg")
        val connection = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 15_000
            readTimeout = 15_000
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("User-Agent", "okhttp/4.12.0")
        }
        connection.outputStream.use { it.write(body.toByteArray(StandardCharsets.UTF_8)) }

        val code = connection.responseCode
        val stream = if (code in 200..299) connection.inputStream else connection.errorStream
        val response = stream.bufferedReader().use { it.readText() }
        connection.disconnect()
        if (code !in 200..299) {
            throw IllegalStateException("сервер вернул HTTP $code")
        }

        val root = JSONObject(response)
        val interfaceObject = root.getJSONObject("config").getJSONObject("interface")
        val addresses = interfaceObject.getJSONObject("addresses")
        val ipv4 = addresses.getString("v4")
        val ipv6 = addresses.optString("v6")
        val peer = root.getJSONObject("config").getJSONArray("peers").getJSONObject(0)
        val peerKey = peer.getString("public_key")
        val endpointValue = peer.get("endpoint")
        val endpoint = when (endpointValue) {
            is JSONObject -> endpointValue.optString("v4").ifBlank {
                endpointValue.optString("v6")
            }
            is String -> endpointValue
            else -> throw IllegalStateException("неполучен endpoint сервера")
        }

        val addressLines = buildString {
            append(ipv4).append("/32")
            if (ipv6.isNotBlank()) append(", ").append(ipv6).append("/128")
        }

        return """
[Interface]
PrivateKey = $privateKey
Address = $addressLines
DNS = 1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001
MTU = 1280

[Peer]
PublicKey = $peerKey
Endpoint = $endpoint
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
""".trimIndent()
    }

    private fun generateKeyPair(): AsymmetricCipherKeyPair {
        val generator = X25519KeyPairGenerator()
        generator.init(KeyGenerationParameters(SecureRandom(), 255))
        return generator.generateKeyPair()
    }
}
