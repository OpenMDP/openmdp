import { codegenNativeComponent, type CodegenTypes, type HostComponent, type ViewProps } from 'react-native';

type ScanEvent = Readonly<{ bytes: CodegenTypes.Int32[] }>;
type NoData = Readonly<{}>;

export interface NativeProps extends ViewProps {
  onScan?: CodegenTypes.DirectEventHandler<ScanEvent>;
  onCameraError?: CodegenTypes.DirectEventHandler<NoData>;
}

export default codegenNativeComponent<NativeProps>('MdpQrScanner') as HostComponent<NativeProps>;
