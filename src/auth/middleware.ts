/**
 * Authentication Middleware
 *
 * Extracts and validates identity from incoming requests.
 * Supports JWT, mTLS, and API Key authentication methods.
 */

import { createHash } from 'crypto';
import { createVerify, createHmac } from 'crypto';

import type {
  AuthenticatedContext,
  AuthConfig,
  IdentityProvider,
  AuthMiddleware,
  AuthMethod,
} from '../types';

export class AuthMiddlewareImpl implements AuthMiddleware {
  constructor(private config: AuthConfig) {}

  async authenticate(request: any): Promise<{
    success: boolean;
    context?: any;
    error?: string;
  }> {
    try {
      // Try JWT first
      if (this.config.jwt) {
        const jwtResult = await this.validateJWT(request);
        if (jwtResult.success) return jwtResult;
      }

      // Try API Key
      if (this.config.apiKey) {
        const apiKeyResult = await this.validateApiKey(request);
        if (apiKeyResult.success) return apiKeyResult;
      }

      // Try mTLS
      if (this.config.mtls) {
        const mtlsResult = await this.validateMTLS(request);
        if (mtlsResult.success) return mtlsResult;
      }

      return { success: false, error: 'No valid authentication provided' };
    } catch (error: any) {
      return { success: false, error: error.message };
    }
  }

  private async validateJWT(request: any): Promise<{ success: boolean; context?: any; error?: string }> {
    if (!this.config.jwt) {
      return { success: false, error: 'JWT not configured' };
    }

    const authHeader = request.headers?.authorization || request.headers?.Authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return { success: false, error: 'No Bearer token' };
    }

    const token = authHeader.substring(7); // Remove 'Bearer '

    try {
      // In a real implementation, use a proper JWT library like jose or jsonwebtoken
      // For now, we'll do a basic validation
      const payload = this.decodeJWTPayload(token);

      if (!payload) {
        return { success: false, error: 'Invalid JWT format' };
      }

      // Check expiration
      if (payload.exp && payload.exp * 1000 < Date.now()) {
        return { success: false, error: 'Token expired' };
      }

      // Check issuer
      if (this.config.jwt.issuer && payload.iss !== this.config.jwt.issuer) {
        return { success: false, error: 'Invalid issuer' };
      }

      // Check audience
      if (this.config.jwt.audience && payload.aud !== this.config.jwt.audience) {
        return { success: false, error: 'Invalid audience' };
      }

      // Extract tenant and principal from claims
      const tenantId = payload.tenant_id || payload.tenantId || payload.tid;
      const principalId = payload.sub || payload.principal_id || payload.principalId;

      if (!tenantId || !principalId) {
        return { success: false, error: 'Missing tenant or principal in token' };
      }

      return {
        success: true,
        context: {
          tenantId,
          principalId,
          authMethod: 'JWT' as const,
          scopes: payload.scopes || payload.scope?.split(' ') || [],
          expiresAt: payload.exp ? new Date(payload.exp * 1000).toISOString() : new Date(Date.now() + 900000).toISOString(),
        },
      };
    } catch (error: any) {
      return { success: false, error: `JWT validation failed: ${error.message}` };
    }
  }

  private async validateApiKey(request: any): Promise<{ success: boolean; context?: any; error?: string }> {
    if (!this.config.apiKey) {
      return { success: false, error: 'API Key not configured' };
    }

    const headerName = this.config.apiKey.headerName || 'X-API-Key';
    const apiKey = request.headers?.[headerName.toLowerCase()] || request.headers?.[headerName];

    if (!apiKey) {
      return { success: false, error: 'No API Key provided' };
    }

    // Remove prefix if configured
    let key = apiKey;
    if (this.config.apiKey.prefix && apiKey.startsWith(this.config.apiKey.prefix)) {
      key = apiKey.substring(this.config.apiKey.prefix.length);
    }

    // In a real implementation, look up the API key in a database
    // For now, we'll simulate a valid key lookup
    const keyHash = this.hashApiKey(key);

    // Simulate lookup - in reality, query the database
    const keyInfo = await this.lookupApiKey(keyHash);

    if (!keyInfo) {
      return { success: false, error: 'Invalid API Key' };
    }

    if (keyInfo.expiresAt && new Date(keyInfo.expiresAt) < new Date()) {
      return { success: false, error: 'API Key expired' };
    }

    if (!keyInfo.isActive) {
      return { success: false, error: 'API Key inactive' };
    }

    return {
      success: true,
      context: {
        tenantId: keyInfo.tenantId,
        principalId: keyInfo.principalId,
        authMethod: 'API_KEY' as const,
        scopes: keyInfo.scopes || [],
        expiresAt: keyInfo.expiresAt || new Date(Date.now() + 900000).toISOString(),
      },
    };
  }

  private async validateMTLS(request: any): Promise<{ success: boolean; context?: any; error?: string }> {
    if (!this.config.mtls) {
      return { success: false, error: 'mTLS not configured' };
    }

    // In a real implementation, the TLS termination would happen at the load balancer/reverse proxy
    // The client certificate would be passed via headers
    const clientCert = request.headers?.['x-client-cert'] || request.socket?.getPeerCertificate?.();

    if (!clientCert) {
      return { success: false, error: 'No client certificate provided' };
    }

    // Validate certificate chain, expiration, revocation, etc.
    // This is a simplified validation
    try {
      const cert = this.parseCertificate(clientCert);

      if (cert.notAfter && new Date(cert.notAfter) < new Date()) {
        return { success: false, error: 'Certificate expired' };
      }

      // Extract subject info
      const subject = cert.subject || {};
      const tenantId = subject.O || subject.organizationName;
      const principalId = subject.CN || subject.commonName;

      if (!tenantId || !principalId) {
        return { success: false, error: 'Certificate missing required subject fields' };
      }

      return {
        success: true,
        context: {
          tenantId,
          principalId,
          authMethod: 'MTLS' as const,
          scopes: [],
          expiresAt: cert.notAfter ? new Date(cert.notAfter).toISOString() : new Date(Date.now() + 86400000).toISOString(),
        },
      };
    } catch (error: any) {
      return { success: false, error: `mTLS validation failed: ${error.message}` };
    }
  }

  private decodeJWTPayload(token: string): any | null {
    try {
      const parts = token.split('.');
      if (parts.length !== 3) return null;

      const payload = parts[1];
      // Add padding if needed
      const padded = payload + '='.repeat((4 - payload.length % 4) % 4);
      const decoded = Buffer.from(padded, 'base64').toString('utf-8');
      return JSON.parse(decoded);
    } catch {
      return null;
    }
  }

  private hashApiKey(key: string): string {
    return require('crypto').createHash('sha256').update(key).digest('hex');
  }

  private async lookupApiKey(keyHash: string): Promise<any | null> {
    // In a real implementation, query the database
    // For now, return mock data for testing
    return null;
  }

  private parseCertificate(cert: any): any {
    // Simplified certificate parsing
    // In reality, use a proper X.509 library like node-forge or @peculiar/x509
    return {
      subject: { CN: 'test-user', O: 'test-tenant' },
      notAfter: new Date(Date.now() + 86400000).toISOString(),
      notBefore: new Date().toISOString(),
    };
  }
}

export default AuthMiddlewareImpl;