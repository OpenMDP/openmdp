package dev.mdp.ffi;

import com.facebook.react.BaseReactPackage;
import com.facebook.react.bridge.NativeModule;
import com.facebook.react.bridge.ReactApplicationContext;
import com.facebook.react.module.model.ReactModuleInfo;
import com.facebook.react.module.model.ReactModuleInfoProvider;
import com.facebook.react.uimanager.ViewManager;
import java.util.Collections;
import java.util.List;

// The bindings' native code is in @ubjs/react-native; this package adds only
// what the endpoint needs from Android.
public class MdpPackage extends BaseReactPackage {
  @Override
  public NativeModule getModule(String name, ReactApplicationContext context) {
    return NativeMdpPlatformSpec.NAME.equals(name) ? new MdpPlatformModule(context) : null;
  }

  @Override
  public ReactModuleInfoProvider getReactModuleInfoProvider() {
    String name = NativeMdpPlatformSpec.NAME;
    return () -> Collections.singletonMap(
        name, new ReactModuleInfo(name, MdpPlatformModule.class.getName(), false, false, false, true));
  }

  @Override
  public List<ViewManager> createViewManagers(ReactApplicationContext context) {
    return Collections.singletonList(new MdpScannerManager());
  }
}
