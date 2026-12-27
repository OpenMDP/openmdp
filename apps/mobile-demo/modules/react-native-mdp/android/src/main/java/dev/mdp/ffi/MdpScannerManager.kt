package dev.mdp.ffi

import com.facebook.react.module.annotations.ReactModule
import com.facebook.react.uimanager.SimpleViewManager
import com.facebook.react.uimanager.ThemedReactContext
import com.facebook.react.uimanager.ViewManagerDelegate
import com.facebook.react.viewmanagers.MdpQrScannerManagerDelegate
import com.facebook.react.viewmanagers.MdpQrScannerManagerInterface

/** Makes [MdpScannerView]s for React Native, as `MdpQrScanner`. */
@ReactModule(name = MdpScannerManager.NAME)
class MdpScannerManager : SimpleViewManager<MdpScannerView>(), MdpQrScannerManagerInterface<MdpScannerView> {
  private val delegate = MdpQrScannerManagerDelegate(this)

  override fun getDelegate(): ViewManagerDelegate<MdpScannerView> = delegate

  override fun getName() = NAME

  override fun createViewInstance(context: ThemedReactContext) = MdpScannerView(context)

  companion object {
    const val NAME = "MdpQrScanner"
  }
}
