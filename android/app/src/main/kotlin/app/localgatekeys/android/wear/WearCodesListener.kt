package app.localgatekeys.android.wear

import app.localgatekeys.android.LgkApp
import app.localgatekeys.core.wear.WearCodes
import com.google.android.gms.wearable.MessageEvent
import com.google.android.gms.wearable.WearableListenerService

/**
 * Sub-plan 06: the watch's tile asks for the current state (it was added, shown or tapped). Only Google Play services
 * binds this service (the base class checks the caller), and the Data Layer delivers only messages from this app's
 * own watch app (same package, same signing key). The request carries nothing; the answer goes to nearby watches only,
 * and is a forget whenever this process has no open vault (as in a process started just for this message).
 */
class WearCodesListener : WearableListenerService() {
    override fun onMessageReceived(event: MessageEvent) {
        if (event.path != WearCodes.PATH_REQUEST) return
        (application as? LgkApp)?.wearCodes?.request()
    }
}
