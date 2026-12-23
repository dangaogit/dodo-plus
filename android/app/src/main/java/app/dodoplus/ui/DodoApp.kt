package app.dodoplus.ui

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.*
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dodoplus.*
import app.dodoplus.data.*
import kotlinx.coroutines.*

typealias Submit = (suspend () -> Unit) -> Unit

@Composable
fun DodoApp(repo: DodoVpnRepository, model: MainModel, incoming: ImportRequest?) {
    LanguageProvider { changeLanguage ->
        AppContent(repo, model, incoming, changeLanguage)
    }
}

@Composable
private fun AppContent(repo: DodoVpnRepository, model: MainModel, incoming: ImportRequest?,
    changeLanguage: (Language) -> Unit) {
    val t = LocalLanguage.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val host = remember { SnackbarHostState() }
    val submit: Submit = { block ->
        scope.launch {
            try { block() }
            catch (e: CancellationException) { throw e }
            catch (e: Exception) { host.showSnackbar(t.error(e)) }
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
            check(BuildConfig.HAS_MOBILE_CORE) { t.preview }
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
    val tabs = rememberSaveableStateHolder()
    var diagnosticTab by rememberSaveable { mutableIntStateOf(1) }
    val names = listOf(t("连接", "Connect"), t("分流", "Routing"), t("诊断", "Diagnostics"), t("设置", "Settings"))
    Scaffold(snackbarHost = { SnackbarHost(host) }, bottomBar = {
        Row(Modifier.fillMaxWidth().navigationBarsPadding().heightIn(min = 64.dp).selectableGroup(),
            verticalAlignment = Alignment.CenterVertically) {
            names.forEachIndexed { i, name ->
                val active = i == tab
                Box(Modifier.weight(1f), contentAlignment = Alignment.Center) {
                    Column(Modifier.clip(CircleShape)
                        .background(if (active) colors.surfaceContainerHigh else colors.background)
                        .sizeIn(minWidth = 60.dp, minHeight = 50.dp)
                        .selectable(active, role = Role.Tab) { tab = i }
                        .padding(horizontal = 6.dp, vertical = 4.dp),
                        horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
                        val ink = if (active) colors.onPrimaryContainer else colors.onSurfaceVariant
                        Glyph(listOf(Mark.Home, Mark.Routes, Mark.Chart, Mark.Settings)[i], ink)
                        Text(name, style = type.labelMedium.copy(fontSize = 11.sp),
                            textAlign = TextAlign.Center, color = ink)
                    }
                }
            }
        }
    }) { padding ->
        Box(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding).imePadding()) {
            tabs.SaveableStateProvider(tab) {
                when (tab) {
                    0 -> ProfilesScreen(repo, profiles, state, submit,
                        openLogs = { diagnosticTab = 0; tab = 2 },
                        add = { model.incoming.value = ImportRequest() },
                        edit = { credentials = it }) { profile ->
                        when {
                            state.running && profile.active -> submit { repo.disconnect() }
                            profile.username != null && !profile.hasPassword -> credentials = profile
                            else -> connect(profile.id)
                        }
                    }
                    1 -> RulesScreen(repo, submit)
                    2 -> DiagnosticsScreen(repo, submit, diagnosticTab) { diagnosticTab = it }
                    else -> SettingsScreen(repo, submit, changeLanguage)
                }
            }
        }
    }
    if (incoming != null) key(incoming) {
        ImportSheet(incoming, repo, { model.incoming.value = null }) { id ->
            model.incoming.value = null
            tab = 0
            credentials = repo.profiles.value.find { it.id == id && it.username != null && !it.hasPassword }
        }
    } else credentials?.let { profile ->
        PasswordSheet(profile, repo, { credentials = null }, profile.active && state.running) {
            credentials = null
            if (!profile.active || !state.running) connect(profile.id)
        }
    }
}
