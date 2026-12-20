/**
 * Zero-dependency structural TypeScript definitions compatible with
 * React-Admin v4 (`>=4.0.0`) and React-Admin v5 (`<6.0.0`) `DataProvider`
 * interfaces, plus typed Paymos resource record contracts.
 *
 * Emits ZERO `import` or `import type` references to `react-admin` or `ra-core`
 * while remaining 100% structurally assignable to `DataProvider` under
 * `--strict` and `--exactOptionalPropertyTypes`.
 */

import type {
  PaymosCryptoAsset,
  PaymosCurrency,
  PaymosDepositNetwork,
  PaymosInvoiceStatus,
  PaymosPaymentChannelNetwork,
  PaymosRefundMode,
  PaymosWithdrawalNetwork,
  PaymosWithdrawalStatus,
} from "./catalog.js";

/** React-Admin record identifier. */
export type Identifier = string | number;

/** React-Admin structural record shape. */
export interface RaRecord<IdentifierType extends Identifier = Identifier> {
  id: IdentifierType;
  [key: string]: any;
}

export interface SortPayload {
  field: string;
  order: "ASC" | "DESC";
}

export interface FilterPayload {
  [key: string]: any;
}

export interface PaginationPayload {
  page: number;
  perPage: number;
}

export interface QueryFunctionContext {
  signal?: AbortSignal | undefined;
}

export interface PageInfo {
  hasNextPage?: boolean;
  hasPreviousPage?: boolean;
}

export interface GetListParams {
  pagination?: PaginationPayload | undefined;
  sort?: SortPayload | undefined;
  filter?: any;
  meta?: any;
  signal?: AbortSignal | undefined;
}

export interface GetListResult<RecordType extends RaRecord = any> {
  data: RecordType[];
  total?: number;
  pageInfo?: PageInfo;
  meta?: any;
}

export interface GetOneParams<RecordType extends RaRecord = any> {
  id: RecordType["id"];
  meta?: any;
  signal?: AbortSignal | undefined;
}

export interface GetOneResult<RecordType extends RaRecord = any> {
  data: RecordType;
  meta?: any;
}

export interface GetManyParams<RecordType extends RaRecord = any> {
  ids: readonly RecordType["id"][];
  meta?: any;
  signal?: AbortSignal | undefined;
}

export interface GetManyResult<RecordType extends RaRecord = any> {
  data: RecordType[];
  meta?: any;
}

export interface GetManyReferenceParams {
  target: string;
  id: Identifier;
  pagination?: PaginationPayload | undefined;
  sort?: SortPayload | undefined;
  filter?: any;
  meta?: any;
  signal?: AbortSignal | undefined;
}

export interface GetManyReferenceResult<RecordType extends RaRecord = any> {
  data: RecordType[];
  total?: number;
  pageInfo?: PageInfo;
  meta?: any;
}

export interface UpdateParams<RecordType extends RaRecord = any> {
  id: RecordType["id"];
  data: Partial<RecordType>;
  previousData?: RecordType | undefined;
  meta?: any;
}

export interface UpdateResult<RecordType extends RaRecord = any> {
  data: RecordType;
  meta?: any;
}

export interface UpdateManyParams<T = any> {
  ids: readonly Identifier[];
  data: Partial<T>;
  meta?: any;
}

export interface UpdateManyResult<RecordType extends RaRecord = any> {
  data?: RecordType["id"][];
  meta?: any;
}

export interface CreateParams<T = any> {
  data: Partial<T>;
  meta?: any;
}

export interface CreateResult<RecordType extends RaRecord = any> {
  data: RecordType;
  meta?: any;
}

export interface DeleteParams<RecordType extends RaRecord = any> {
  id: RecordType["id"];
  previousData?: RecordType | undefined;
  meta?: any;
  signal?: AbortSignal | undefined;
}

export interface DeleteResult<RecordType extends RaRecord = any> {
  data: RecordType;
  meta?: any;
}

export interface DeleteManyParams<RecordType extends RaRecord = any> {
  ids: readonly RecordType["id"][];
  meta?: any;
  signal?: AbortSignal | undefined;
}

export interface DeleteManyResult<RecordType extends RaRecord = any> {
  data?: RecordType["id"][];
  meta?: any;
}

/**
 * Structural React-Admin DataProvider interface compatible with both
 * `react-admin@4` and `react-admin@5` (`ra-core`).
 */
export interface ReactAdminDataProvider<ResourceType extends string = string> {
  getList: <RecordType extends RaRecord = any>(
    resource: ResourceType,
    params: GetListParams & QueryFunctionContext,
  ) => Promise<GetListResult<RecordType>>;
  getOne: <RecordType extends RaRecord = any>(
    resource: ResourceType,
    params: GetOneParams<RecordType> & QueryFunctionContext,
  ) => Promise<GetOneResult<RecordType>>;
  getMany: <RecordType extends RaRecord = any>(
    resource: ResourceType,
    params: GetManyParams<RecordType> & QueryFunctionContext,
  ) => Promise<GetManyResult<RecordType>>;
  getManyReference: <RecordType extends RaRecord = any>(
    resource: ResourceType,
    params: GetManyReferenceParams & QueryFunctionContext,
  ) => Promise<GetManyReferenceResult<RecordType>>;
  update: <RecordType extends RaRecord = any>(
    resource: ResourceType,
    params: UpdateParams<RecordType>,
  ) => Promise<UpdateResult<RecordType>>;
  updateMany: <RecordType extends RaRecord = any>(
    resource: ResourceType,
    params: UpdateManyParams,
  ) => Promise<UpdateManyResult<RecordType>>;
  create: <
    RecordType extends Omit<RaRecord, "id"> = any,
    ResultRecordType extends RaRecord = RecordType & { id: Identifier },
  >(
    resource: ResourceType,
    params: CreateParams<RecordType>,
  ) => Promise<CreateResult<ResultRecordType>>;
  delete: <RecordType extends RaRecord = any>(
    resource: ResourceType,
    params: DeleteParams<RecordType>,
  ) => Promise<DeleteResult<RecordType>>;
  deleteMany: <RecordType extends RaRecord = any>(
    resource: ResourceType,
    params: DeleteManyParams<RecordType>,
  ) => Promise<DeleteManyResult<RecordType>>;
  supportAbortSignal?: boolean;
  [key: string]: any;
}

/** Canonical Paymos resources exposed by the React-Admin DataProvider. */
export const PAYMOS_DATA_PROVIDER_RESOURCES = Object.freeze([
  "invoices",
  "balances",
  "withdrawals",
  "payment-channels",
  "payment-channel-deposits",
  "refunds",
] as const);

export type PaymosResource = (typeof PAYMOS_DATA_PROVIDER_RESOURCES)[number];

/** Paymos invoice line item (`products[]` on `POST /v1/invoices`). */
export interface PaymosInvoiceProduct {
  readonly title: string;
  readonly description?: string | undefined;
  readonly quantity: number;
  readonly unit_amount: string;
}

/** Normalized Paymos Invoice record (`id` mirrors `invoice_id`). */
export interface PaymosInvoiceRecord extends RaRecord<string> {
  id: string;
  invoice_id: string;
  project_id: string;
  status: PaymosInvoiceStatus;
  is_final: boolean;
  is_test: boolean;
  external_order_id?: string | undefined;
  client_id?: string | null | undefined;
  amount?: string | undefined;
  currency?: PaymosCurrency | string | undefined;
  network?: PaymosDepositNetwork | string | null | undefined;
  payment_url?: string | undefined;
  created_at: number | string;
  updated_at?: number | string | undefined;
  expires_at?: number | string | null | undefined;
  completed_at?: number | string | null | undefined;
  paid_late_at?: number | string | null | undefined;
}

/** Normalized Paymos Balance record (`id` is `currency` or `currency:network`). */
export interface PaymosBalanceRecord extends RaRecord<string> {
  id: string;
  currency: PaymosCryptoAsset | string;
  available: string;
  network?: PaymosWithdrawalNetwork | string | undefined;
}

/** Normalized Paymos Withdrawal record (`id` mirrors `withdrawal_id`). */
export interface PaymosWithdrawalRecord extends RaRecord<string> {
  id: string;
  withdrawal_id: string;
  external_order_id?: string | undefined;
  status: PaymosWithdrawalStatus | string;
  is_final: boolean;
  is_test: boolean;
  amount: string;
  fee?: string | null | undefined;
  currency: PaymosCryptoAsset | string;
  network: PaymosWithdrawalNetwork | string;
  destination_address: string;
  created_at: number | string;
  completed_at?: number | string | null | undefined;
  failed_at?: number | string | null | undefined;
  cancelled_at?: number | string | null | undefined;
}

/** Normalized Paymos Payment Channel record. */
export interface PaymosPaymentChannelRecord extends RaRecord<string> {
  id: string;
  project_id?: string | undefined;
  external_id: string;
  status: string;
  is_test?: boolean | undefined;
  created_at?: number | string | undefined;
}

/** Normalized Paymos Payment Channel Deposit record (`pcd_*`). */
export interface PaymosPaymentChannelDepositRecord extends RaRecord<string> {
  id: string;
  payment_channel_id?: string | undefined;
  status: string;
  is_final?: boolean | undefined;
  is_test?: boolean | undefined;
  network?: PaymosPaymentChannelNetwork | string | undefined;
  currency?: PaymosCryptoAsset | string | undefined;
  gross?: string | undefined;
}

/** Normalized Paymos Refund record (`id` mirrors `withdrawal_id`). */
export interface PaymosRefundRecord extends RaRecord<string> {
  id: string;
  withdrawal_id: string;
  invoice_id: string;
  mode: PaymosRefundMode | string;
  amount: string;
  currency: PaymosCryptoAsset | string;
  network: PaymosWithdrawalNetwork | string;
  status: PaymosWithdrawalStatus | string;
  first_sender: string;
  created_at: number | string;
  type: "refund" | string;
  project_id: string;
  external_order_id?: string | undefined;
  is_final?: boolean | undefined;
  is_test?: boolean | undefined;
}

/** Extended Paymos DataProvider with typed channel actions & cursor cache reset. */
export interface PaymosDataProvider extends ReactAdminDataProvider<string> {
  readonly supportAbortSignal: true;
  blockPaymentChannel: (
    id: string,
    options?: { readonly signal?: AbortSignal | undefined },
  ) => Promise<GetOneResult<PaymosPaymentChannelRecord>>;
  unblockPaymentChannel: (
    id: string,
    options?: { readonly signal?: AbortSignal | undefined },
  ) => Promise<GetOneResult<PaymosPaymentChannelRecord>>;
  clearPaginationCache: () => void;
}
