package app.dodoplus

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dodoplus.ui.DodoApp
import app.dodoplus.ui.theme.DodoTheme
import kotlinx.coroutines.flow.MutableStateFlow

data class ImportRequest(val uri: Uri? = null, val text: String = "")

class MainModel : ViewModel() {
    val incoming = MutableStateFlow<ImportRequest?>(null)
    var pendingProfile: String? = null

    fun handle(intent: Intent) {
        val uri = when (intent.action) {
            Intent.ACTION_VIEW -> intent.data
            Intent.ACTION_SEND -> intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                ?: intent.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.uri
            else -> return
        }
        val text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString().orEmpty()
        if (uri != null || text.isNotBlank()) incoming.value = ImportRequest(uri, text)
    }
}

class MainActivity : ComponentActivity() {
    private val model by viewModels<MainModel>()
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null) model.handle(intent)
        setContent {
            DodoTheme {
                DodoApp(dodo.vpn, model, model.incoming.collectAsStateWithLifecycle().value)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        model.handle(intent)
    }
}
