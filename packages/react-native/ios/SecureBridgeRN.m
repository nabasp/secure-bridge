#import <React/RCTBridgeModule.h>
#import <React/RCTEventEmitter.h>

// Registers the Swift `SecureBridgeRN` (an RCTEventEmitter) with React Native
// and exposes its methods to JS. Backward compatible: the interop layer bridges
// this legacy module under the New Architecture.
@interface RCT_EXTERN_MODULE (SecureBridgeRN, RCTEventEmitter)

RCT_EXTERN_METHOD(attach
                  : (nonnull NSNumber *)reactTag configJson
                  : (NSString *)configJson resolver
                  : (RCTPromiseResolveBlock)resolve rejecter
                  : (RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(send : (NSString *)bridgeId payloadJson : (NSString *)payloadJson)

RCT_EXTERN_METHOD(registerResponder : (NSString *)bridgeId event : (NSString *)event)

RCT_EXTERN_METHOD(respondResult
                  : (NSString *)bridgeId requestId
                  : (NSString *)requestId resultJson
                  : (NSString *)resultJson)

RCT_EXTERN_METHOD(detach : (NSString *)bridgeId)

@end
