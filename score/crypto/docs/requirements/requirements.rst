..
   # *******************************************************************************
   # Copyright (c) 2026 Contributors to the Eclipse Foundation
   #
   # See the NOTICE file(s) distributed with this work for additional
   # information regarding copyright ownership.
   #
   # This program and the accompanying materials are made available under the
   # terms of the Apache License Version 2.0 which is available at
   # https://www.apache.org/licenses/LICENSE-2.0
   #
   # SPDX-License-Identifier: Apache-2.0
   # *******************************************************************************

Crypto Requirements
###################

.. document:: Crypto Requirements
   :id: doc__crypto_crypto_requirements
   :version: 1
   :status: draft
   :safety: QM
   :security: YES
   :realizes: wp__requirements_comp[version==1]

Hash Functionality
==================

The requirements in this section specify behavior provided by the Crypto
component's hash API. They do not make qualification claims about a complete
deployed system.

.. comp_req:: Support SHA-2 hash algorithms
   :id: comp_req__crypto__hash_algorithms
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__hashing_algo_sha2
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall provide SHA-256, SHA-384, and SHA-512 hash
   operations.

.. comp_req:: Provide streaming hash operation
   :id: comp_req__crypto__hash_streaming
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall support incremental hashing through the ordered
   ``Init()``, zero or more ``Update()``, and ``Finalize()`` operations.

.. comp_req:: Provide single-shot hash operation
   :id: comp_req__crypto__hash_single_shot
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall support hashing an input buffer through
   ``SingleShot()`` and shall produce the same digest as the corresponding
   streaming operation.

.. comp_req:: Report hash digest size
   :id: comp_req__crypto__hash_digest_size
   :version: 1
   :reqtype: Interface
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   For each supported hash algorithm, the Crypto component shall expose through
   the hash interface the digest output size, in bytes, required by that
   algorithm.

.. comp_req:: Reject undersized hash output buffers
   :id: comp_req__crypto__hash_output_buffer
   :version: 1
   :reqtype: Interface
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall reject a hash operation when the caller-provided
   output buffer is smaller than the digest size of the configured algorithm.

.. comp_req:: Preserve hash state after output-buffer validation
   :id: comp_req__crypto__hash_output_buffer_retry
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   When streaming hash finalization reports that the output buffer is too small,
   the Crypto component shall preserve the active hash state so that
   ``Finalize()`` can be retried with a sufficient output buffer.

.. comp_req:: Reject unsupported hash algorithms
   :id: comp_req__crypto__hash_unsupported_algorithm
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall report an unsupported-algorithm error when a hash
   algorithm cannot be resolved by the selected provider and shall not substitute
   a digest size or another algorithm.

.. comp_req:: Maintain provider-independent hash results
   :id: comp_req__crypto__hash_provider_parity
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   For each supported hash algorithm, the Crypto stack shall return identical
   digests for identical input bytes independent of the selected provider.

Provider Selection
==================

.. comp_req:: Honor preferred-provider fallback for context creation
   :id: comp_req__crypto__provider_fallback
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__sw_fallback
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   When context creation requests a preferred provider category, the Crypto
   component shall use the corresponding fallback category only if the preferred
   provider is unavailable or does not support the requested operation.

Certificate Management
======================

.. comp_req:: Parse a certificate
   :id: comp_req__crypto__cert_parse
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall parse one DER or PEM encoded X.509 certificate into a certificate resource
   owned by the caller.

.. comp_req:: Parse a certificate sequence
   :id: comp_req__crypto__cert_parse_sequence
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall parse consecutive PEM certificates, or consecutive DER certificates, into
   certificate resources in input order, without checking their chain relationships or trust.

.. comp_req:: Parse a certificate sequence completely or not at all
   :id: comp_req__crypto__cert_parse_seq_atomic
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   When any certificate of a sequence cannot be parsed, the Crypto component shall register none of the
   certificates of that sequence.

.. comp_req:: Refuse certificate input in other formats
   :id: comp_req__crypto__cert_format_refused
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall refuse certificate input whose format is neither DER nor PEM as an invalid
   argument, and shall register no certificate for it.

.. comp_req:: Save a certificate to a slot
   :id: comp_req__crypto__cert_save
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall store a certificate resource, or the certificate of a certificate slot, in a
   target certificate slot, replacing the certificate stored there, and shall keep the source available.

.. comp_req:: Save a certificate with its CRL
   :id: comp_req__crypto__cert_save_with_crl
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   When saving a certificate with its CRL, the Crypto component shall store with it the CRL associated
   with the certificate resource, otherwise the CRL of its source slot, provided that the certificate
   issued that CRL; otherwise it shall store the certificate without a CRL.

.. comp_req:: Load a certificate from a slot
   :id: comp_req__crypto__cert_load
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall load the certificate stored in a certificate slot as a certificate resource
   owned by the caller.

.. comp_req:: Clear a certificate slot
   :id: comp_req__crypto__cert_clear
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall clear a certificate slot by removing its certificate and its CRL, leaving the
   slot empty.

.. comp_req:: Export a certificate
   :id: comp_req__crypto__cert_export
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall export a certificate resource, or the certificate of a certificate slot, in
   DER or PEM encoding.

.. comp_req:: Convert a certificate encoding
   :id: comp_req__crypto__cert_convert
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall convert one encoded certificate between DER and PEM without registering it.

.. comp_req:: Report the output size of an export or conversion
   :id: comp_req__crypto__cert_output_size
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall report, before a certificate export or conversion, the size in bytes of its
   output.

.. comp_req:: Provide certificate fields
   :id: comp_req__crypto__cert_object_fields
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall provide for a certificate resource or a certificate slot the subject, issuer,
   validity period, serial number, SHA-256 fingerprint, public-key algorithm, and the metadata of its CRL
   when it has one.

.. comp_req:: Provide certificate slot state
   :id: comp_req__crypto__cert_slot_object_state
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall provide for a certificate slot whether it holds a certificate and whether it
   holds a CRL.

.. comp_req:: Keep certificate objects unchanged once obtained
   :id: comp_req__crypto__cert_object_snapshot
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall report through a certificate object the values read when the object was
   obtained, and shall report a later change of the certificate or its CRL through an object obtained
   after the change.

.. comp_req:: Keep certificate slot objects unchanged once obtained
   :id: comp_req__crypto__cert_slot_obj_snapshot
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall report through a certificate slot object the state read when the object was
   obtained, and shall report a later change of the slot's certificate or CRL through an object obtained
   after the change.

.. comp_req:: Associate a CRL with a certificate resource
   :id: comp_req__crypto__crl_import_session
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall associate a CRL with a certificate resource for the lifetime of that
   resource, without requiring write access to any certificate slot.

.. comp_req:: Store a CRL in a certificate slot
   :id: comp_req__crypto__crl_import_slot
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall store a CRL persistently in a certificate slot, associated with the slot's
   certificate.

.. comp_req:: Accept only a CRL issued by its certificate
   :id: comp_req__crypto__crl_issuer_check
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall refuse to associate or store a CRL that was not issued by the certificate it
   is imported for.

.. comp_req:: Refuse CRL input in other formats
   :id: comp_req__crypto__crl_format_refused
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall refuse CRL input whose format is neither DER nor PEM as an invalid argument,
   and shall associate or store no CRL for it.

.. comp_req:: Remove the CRL of a certificate slot
   :id: comp_req__crypto__crl_delete
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall remove the CRL stored in a certificate slot and keep the slot's certificate.

.. comp_req:: Refuse certificate slot changes without write access
   :id: comp_req__crypto__cert_slot_write_access
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall refuse to save, clear, import a CRL into, or remove the CRL of a certificate
   slot for a client without write access to that slot, and shall leave the slot unchanged.

Trust-Store Management
======================

.. comp_req:: Add a certificate to a trust store
   :id: comp_req__crypto__tstore_add
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall add a certificate to a trust store by storing it in a free certificate slot
   owned by that trust store, as an enabled member.

.. comp_req:: Add a trust-store member once
   :id: comp_req__crypto__tstore_add_existing
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   When a certificate is already a member of a trust store, the Crypto component shall report success for
   adding it to that trust store without adding a further member.

.. comp_req:: Add a trust-store member with its CRL
   :id: comp_req__crypto__tstore_add_with_crl
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   When adding a certificate with its CRL, the Crypto component shall store with the member the CRL
   associated with the certificate resource, otherwise the CRL of its source slot, provided that the
   certificate issued that CRL; otherwise it shall add the certificate without a CRL.

.. comp_req:: Remove a trust-store member
   :id: comp_req__crypto__tstore_remove
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall remove a member owned by a trust store, identified by a certificate resource
   or by its SHA-256 fingerprint, and shall clear the member's slot.

.. comp_req:: Remove only owned trust-store members
   :id: comp_req__crypto__tstore_remove_owned
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall refuse to remove a trust-store member that is not owned by the trust store.

.. comp_req:: Disable a trust-store member
   :id: comp_req__crypto__tstore_disable
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall disable a trust-store member, keeping it in the trust store and excluding it
   from the trust anchors.

.. comp_req:: Enable a trust-store member
   :id: comp_req__crypto__tstore_enable
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall enable a disabled trust-store member, including it in the trust anchors.

.. comp_req:: Enable a conditional member only with accepted content
   :id: comp_req__crypto__tstore_enable_condition
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall refuse to enable a conditional external trust-store member whose current
   certificate does not match an accepted fingerprint.

.. comp_req:: Acknowledge changed content of a conditional member
   :id: comp_req__crypto__tstore_acknowledge
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall accept the current certificate of a conditional external trust-store member
   and enable the member only when the certificate's SHA-256 fingerprint matches the fingerprint the
   caller presents.

.. comp_req:: Import a CRL for an owned trust-store member
   :id: comp_req__crypto__tstore_member_crl
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall store a CRL for a trust-store member owned by the trust store, provided that
   the member's certificate issued it.

.. comp_req:: Remove the CRL of an owned trust-store member
   :id: comp_req__crypto__tstore_member_crl_del
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall remove the CRL of a trust-store member owned by the trust store.

.. comp_req:: Change member CRLs only for owned members
   :id: comp_req__crypto__tstore_member_crl_owned
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall refuse a CRL import or removal through a trust store for a member that the
   trust store does not own.

.. comp_req:: Refuse trust-store changes without write access
   :id: comp_req__crypto__tstore_write_access
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall refuse every change of a trust store's members, their state, or their CRLs
   for a client without write access to that trust store, and shall leave the trust store unchanged.

.. comp_req:: List trust-store members
   :id: comp_req__crypto__tstore_members
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall provide for a trust store each member's slot, SHA-256 fingerprint, subject,
   issuer, serial number, membership kind, and status.

.. comp_req:: Read trust-store members individually
   :id: comp_req__crypto__tstore_object_snapshot
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall report each member of a trust-store object as read when that member was
   read.

.. comp_req:: Provide the certificate and slot of a trust-store member
   :id: comp_req__crypto__tstore_member_objects
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall provide, for a client that may read a trust store, the certificate object and
   the certificate slot object of each member through the member's slot, with the certificate's SHA-256
   fingerprint equal to the member's.

Certificate Verification
========================

.. comp_req:: Build a certification path to a trust anchor
   :id: comp_req__crypto__cert_verify_path
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall verify a certificate by building a path from it
   through the presented and untrusted certificates to a trust anchor.

.. comp_req:: Verify at the requested time
   :id: comp_req__crypto__cert_verify_time
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall evaluate certificate validity at the requested
   verification time, and at the current time when none is requested.

.. comp_req:: Report a completed verification as a result
   :id: comp_req__crypto__cert_verify_result
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall report a completed verification, including a
   rejected certificate, as a ``CertVerifyResult``, and shall report an error
   only when the verification could not be performed.

.. comp_req:: Terminate at a self-signed root
   :id: comp_req__crypto__cert_root_required
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   With ``ChainTerminationPolicy::kRootRequired``, the Crypto component shall
   accept a path only when it ends at a self-signed root among the trust
   anchors.

.. comp_req:: Terminate at the first trust anchor
   :id: comp_req__crypto__cert_anchor_terminated
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   With ``ChainTerminationPolicy::kTrustStoreTerminated``, the Crypto
   component shall accept a path that ends at the first trust anchor reached,
   including an intermediate certificate.

.. comp_req:: Provide the verified chain
   :id: comp_req__crypto__cert_verified_chain
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   After a ``kValid`` result, the Crypto component shall provide the verified
   chain from the leaf to the trust anchor.

.. comp_req:: Use the selected revocation sources
   :id: comp_req__crypto__cert_revocation_sources
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall check revocation using only the sources
   selected by ``RevocationCheckPolicy``.

.. comp_req:: Report a revoked certificate
   :id: comp_req__crypto__cert_revoked
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall report ``kRevoked`` for a certificate that
   available revocation evidence identifies as revoked.

.. comp_req:: Fail closed without revocation evidence
   :id: comp_req__crypto__cert_fail_closed
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   With ``RevocationCoveragePolicy::kFailClosed``, the Crypto component shall
   report ``kRevocationStatusUnavailable`` for a certificate that needs
   checking and has no fresh applicable revocation evidence.

.. comp_req:: Continue without revocation evidence
   :id: comp_req__crypto__cert_best_effort
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   With ``RevocationCoveragePolicy::kBestEffort``, the Crypto component shall
   not fail a verification only because fresh revocation evidence is missing.

.. comp_req:: Check revocation below the trust anchor
   :id: comp_req__crypto__cert_revocation_scope
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   When a revocation source is selected, the Crypto component shall check the
   revocation of every certificate of the path below the trust anchor that
   ends the path.

.. comp_req:: Check revocation of a pinned leaf
   :id: comp_req__crypto__cert_revocation_pinned_leaf
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   When a revocation source is selected and the leaf is the trust anchor, the
   Crypto component shall check the revocation of the leaf.

.. comp_req:: Exclude the trust anchor from revocation checking
   :id: comp_req__crypto__cert_revocation_anchor
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall exclude from revocation checking the trust anchor
   that ends the path, unless it is the leaf, and every certificate above that
   trust anchor.

.. comp_req:: Report a violated path constraint
   :id: comp_req__crypto__cert_constraints
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall report ``kConstraintViolation`` for a path in
   which a certificate violates its basic constraints, its key usage for
   certificate signing, or the name or policy constraints of the path.

.. comp_req:: Report the CRLs used
   :id: comp_req__crypto__cert_used_crls
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   With ``VerificationEvidenceMode::kChainAndCrl``, the Crypto component shall
   report the metadata of exactly the CRLs that a certificate of the path was
   checked against, in the order of use.

Hash Context Lifecycle
======================

.. comp_req:: Reset reusable hash contexts
   :id: comp_req__crypto__hash_context_reset
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall allow an initialized or completed hash context to
   be reset to the idle state without changing its algorithm or provider binding.

.. needextend:: "c.this_doc()"
   :+tags: crypto
