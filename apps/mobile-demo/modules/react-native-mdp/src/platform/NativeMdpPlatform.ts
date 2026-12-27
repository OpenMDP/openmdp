import { TurboModuleRegistry, type CodegenTypes, type TurboModule } from 'react-native';

// A method that returns nothing runs later, on another thread, and a failure
// in it ends the app. So a method that must be done on return, or that can
// fail, returns `true`.
export interface Spec extends TurboModule {
  getPaths(): { storeDir: string; storeRoot: string; settingsDir: string };
  readSettings(): string | null;
  writeSettings(text: string): boolean;
  startEndpointService(title: string | null): boolean;
  stopEndpointService(): void;
  decodeQrImage(path: string): Array<number> | null;
  getNetworkType(): string;
  startWatchingNetwork(): void;
  stopWatchingNetwork(): void;
  readonly onNetworkChange: CodegenTypes.EventEmitter<{ reason: string; networkType: string }>;
}

export default TurboModuleRegistry.getEnforcing<Spec>('MdpPlatform');
