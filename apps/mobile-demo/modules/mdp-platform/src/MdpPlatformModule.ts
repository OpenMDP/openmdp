import { NativeModule, requireNativeModule } from 'expo';

import type { MdpPlatformEvents, NetworkType, PlatformPaths } from './MdpPlatform.types';

declare class MdpPlatformModule extends NativeModule<MdpPlatformEvents> {
  getPaths(): PlatformPaths;
  getNetworkType(): NetworkType;
  readSettings(): string | null;
  writeSettings(text: string): void;
  startEndpointService(): void;
  stopEndpointService(): void;
  shareLog(fileName: string, text: string): void;
  shareDatagram(packet: number[]): string;
  pickFile(): Promise<number[] | null>;
  decodeQrImage(path: string): number[] | null;
}

export default requireNativeModule<MdpPlatformModule>('MdpPlatform');
