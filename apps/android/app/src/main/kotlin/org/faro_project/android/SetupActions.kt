package org.faro_project.android

import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.provider.Settings

/** The system screens that fix each missing permission. Each one only turns something on. */
object SetupActions {
    fun launch(activity: Activity, step: SetupStep) {
        when (step) {
            SetupStep.NOTIFICATIONS -> activity.startActivity(SetupActivity.intent(activity))
            SetupStep.ACCESSIBILITY -> openAccessibility(activity)
            SetupStep.DEVICE_ADMIN -> requestAdmin(activity)
            SetupStep.BATTERY -> requestBattery(activity)
            SetupStep.VPN -> requestVpn(activity)
        }
    }

    /** The system's own question about the VPN, then the tunnel starts; nothing leaves the phone by it. */
    fun requestVpn(activity: Activity) {
        val ask = VpnService.prepare(activity)
        if (ask != null) activity.startActivity(ask) else FaroVpnService.start(activity)
    }

    /** Where Always-on VPN is turned on (Android lets only the member do it). */
    fun openVpnSettings(activity: Activity) = activity.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))

    fun openAccessibility(activity: Activity) =
        activity.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))

    fun openAppInfo(activity: Activity) = activity.startActivity(
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", activity.packageName, null)),
    )

    fun openNotificationSettings(activity: Activity) = activity.startActivity(
        Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, activity.packageName),
    )

    fun requestAdmin(activity: Activity) = activity.startActivity(
        Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN)
            .putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, Permissions.adminComponent(activity))
            .putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION, activity.getString(R.string.setup_admin_explanation)),
    )

    @android.annotation.SuppressLint("BatteryLife")
    fun requestBattery(activity: Activity) = activity.startActivity(
        Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:${activity.packageName}")),
    )

    /** The label of the button that fixes [step] from the status screen. */
    fun fixLabel(activity: Activity, step: SetupStep): String = activity.getString(
        when (step) {
            SetupStep.NOTIFICATIONS -> R.string.fix_notifications
            SetupStep.ACCESSIBILITY -> R.string.fix_accessibility
            SetupStep.DEVICE_ADMIN -> R.string.fix_device_admin
            SetupStep.BATTERY -> R.string.fix_battery
            SetupStep.VPN -> R.string.fix_vpn
        },
    )

    fun problemText(activity: Activity, step: SetupStep): String = activity.getString(
        when (step) {
            SetupStep.NOTIFICATIONS -> R.string.problem_notifications
            SetupStep.ACCESSIBILITY -> R.string.problem_accessibility
            SetupStep.DEVICE_ADMIN -> R.string.problem_device_admin
            SetupStep.BATTERY -> R.string.problem_battery
            SetupStep.VPN -> R.string.problem_vpn
        },
    )
}
