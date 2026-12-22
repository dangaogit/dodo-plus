package app.dodoplus.ui

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.*
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dodoplus.*
import app.dodoplus.data.*
import app.dodoplus.ui.theme.Tokens
import kotlinx.coroutines.*

typealias Submit = (suspend () -> Unit) -> Unit

@Composable
fun Panel(content: @Composable ColumnScope.() -> Unit) {
    Surface(shape = Tokens.panel, modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(Tokens.inset), verticalArrangement = Arrangement.spacedBy(8.dp), content = content)
    }
}

@Composable
fun Caption(text: String) = Text(text, style = MaterialTheme.typography.bodyMedium,
    color = MaterialTheme.colorScheme.onSurfaceVariant)

@Composable
fun Heading(text: String) = Text(text, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)

@Composable
fun Page(title: String, content: LazyListScope.() -> Unit) {
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(Tokens.margin),
        verticalArrangement = Arrangement.spacedBy(Tokens.gap)) {
        item { Text(title, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold) }
        content()
    }
}

@Composable
private fun TabIcon(index: Int) {
    val ink = LocalContentColor.current
    Canvas(Modifier.size(24.dp)) {
        val u = size.width / 24
        fun line(a: Int, b: Int, c: Int, d: Int) =
            drawLine(ink, Offset(a*u, b*u), Offset(c*u, d*u), 2*u, StrokeCap.Round)
        when (index) {
            0 -> {
                drawArc(ink, -60f, 300f, false, Offset(3*u, 3*u), size * 0.75f, style = Stroke(2*u, cap = StrokeCap.Round))
                line(12, 2, 12, 11)
            }
            1 -> {
                line(4, 19, 4, 5); line(4, 5, 8, 9); line(4, 5, 1, 9)
                line(4, 18, 18, 5); line(18, 5, 18, 11); line(18, 5, 12, 5)
            }
            2 -> {
                line(2, 13, 6, 13); line(6, 13, 10, 4); line(10, 4, 14, 20)
                line(14, 20, 18, 11); line(18, 11, 22, 11)
            }
            else -> for (y in listOf(6, 12, 18)) {
                val x = if (y == 12) 16 else 8
                line(3, y, x - 3, y); line(x + 3, y, 21, y)
                drawCircle(ink, 2.3f*u, Offset(x*u, y*u), style = Stroke(1.8f*u))
            }
        }
    }
}

@Composable
fun DodoApp(repo: DodoVpnRepository, model: MainModel, incoming: ImportRequest?) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val host = remember { SnackbarHostState() }
    val submit: Submit = { block ->
        scope.launch {
            try { block() }
            catch (e: CancellationException) { throw e }
            catch (e: Exception) { host.showSnackbar(e.message?.take(240) ?: "操作失败") }
        }
    }
    var tab by rememberSaveable { mutableIntStateOf(0) }
    val profiles by repo.profiles.collectAsStateWithLifecycle()
    val state by repo.connectionState.collectAsStateWithLifecycle()
    var credentials by remember { mutableStateOf<ProfileSummary?>(null) }
    val consent = rememberLauncherForActivityResult(StartActivityForResult()) { result ->
        val id = model.pendingProfile
        model.pendingProfile = null
        if (id != null && result.resultCode == Activity.RESULT_OK) submit { repo.toggleProfileConnection(id) }
    }
    val notification = rememberLauncherForActivityResult(RequestPermission()) {
        model.pendingProfile?.let { id ->
            submit {
                val prepare = VpnService.prepare(context)
                if (prepare != null) consent.launch(prepare)
                else { model.pendingProfile = null; repo.toggleProfileConnection(id) }
            }
        }
    }
    fun connect(id: String) {
        submit {
            check(BuildConfig.HAS_MOBILE_CORE) { "预览版无法连接，请集成 dodo-mobile" }
            model.pendingProfile = id
            if (context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                notification.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                val prepare = VpnService.prepare(context)
                if (prepare == null) { model.pendingProfile = null; repo.toggleProfileConnection(id) }
                else consent.launch(prepare)
            }
        }
    }
    val names = listOf("连接", "分流", "诊断", "设置")
    Scaffold(snackbarHost = { SnackbarHost(host) }, bottomBar = {
        NavigationBar {
            names.forEachIndexed { i, name ->
                NavigationBarItem(tab == i, { tab = i }, icon = { TabIcon(i) }, label = { Text(name) })
            }
        }
    }) { padding ->
        Box(Modifier.padding(padding).consumeWindowInsets(padding).imePadding()) {
            when (tab) {
                0 -> ProfilesScreen(repo, profiles, state, submit, { model.incoming.value = ImportRequest() },
                    { credentials = it }, { profile ->
                        when {
                            state.running && profile.active -> submit { repo.disconnect() }
                            profile.username != null && !profile.hasPassword -> credentials = profile
                            else -> connect(profile.id)
                        }
                    })
                1 -> RulesScreen(repo, submit)
                2 -> DiagnosticsScreen(repo, submit)
                else -> SettingsScreen(repo, submit)
            }
        }
    }
    if (incoming != null) key(incoming) {
        ImportSheet(incoming, repo, { model.incoming.value = null }) {
            model.incoming.value = null
            tab = 0
        }
    }
    credentials?.let { profile ->
        PasswordSheet(profile, repo, { credentials = null }) {
            credentials = null
            if (!profile.active || !state.running) connect(profile.id)
        }
    }
}
