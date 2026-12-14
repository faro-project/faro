package org.faro_project.android

import android.Manifest
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.faro_project.android.ui.FaroTheme
import org.faro_project.android.ui.SetupScreen
import org.faro_project.android.ui.SetupStepActions

/**
 * The guided setup after enrollment: one missing permission at a time, with what it is for. Each step
 * only turns something on; nothing here can turn monitoring off.
 */
class SetupActivity : ComponentActivity() {
    private var step by mutableStateOf<SetupStep?>(SetupStep.NOTIFICATIONS)
    private val askPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { refresh() }
    private val vpnConsent = SetupActions.vpnConsent(this) { refresh() }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val actions = SetupStepActions(
            primary = {
                when (step) {
                    SetupStep.NOTIFICATIONS -> askNotifications()
                    SetupStep.ACCESSIBILITY -> SetupActions.openAccessibility(this)
                    SetupStep.DEVICE_ADMIN -> SetupActions.requestAdmin(this)
                    SetupStep.BATTERY -> SetupActions.requestBattery(this)
                    SetupStep.VPN -> SetupActions.requestVpn(this, vpnConsent)
                    SetupStep.VPN_LOCKDOWN -> SetupActions.openVpnSettings(this)
                    null -> Unit
                }
            },
            secondary = {
                when (step) {
                    SetupStep.NOTIFICATIONS -> SetupActions.openNotificationSettings(this)
                    SetupStep.ACCESSIBILITY -> SetupActions.openAppInfo(this)
                    SetupStep.VPN -> SetupActions.openVpnSettings(this)
                    else -> Unit
                }
            },
            done = {
                startActivity(Intent(this, StatusActivity::class.java))
                finish()
            },
        )
        setContent { FaroTheme { SetupScreen(step, actions) } }
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    private fun refresh() {
        step = Permissions.state(this).nextStep()
        if (step == null) MonitorService.start(this)
    }

    private fun askNotifications() {
        val canAsk = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            (shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS) || !askedBefore())
        if (canAsk) {
            markAsked()
            askPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            // Refused for good (or switched off in Settings): only Settings can turn it on.
            SetupActions.openNotificationSettings(this)
        }
    }

    private fun askedBefore() = getPreferences(Context.MODE_PRIVATE).getBoolean("asked_notifications", false)

    private fun markAsked() = getPreferences(Context.MODE_PRIVATE).edit().putBoolean("asked_notifications", true).apply()

    companion object {
        fun intent(context: Context): Intent = Intent(context, SetupActivity::class.java)
    }
}
