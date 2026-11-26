import type { DisclosureReceipt, TaskDecisionCode, TaskRecord, TaskStatus } from "./types.ts";

export interface TaskStatusUpdate {
  readonly status: TaskStatus;
  readonly decisionCode: TaskDecisionCode;
  readonly providerId?: string;
  readonly modelId?: string;
  readonly completedAt?: Date;
}

export interface TaskRepository {
  saveTaskAndReceipt(actorUserId: string, task: TaskRecord, receipt: DisclosureReceipt): Promise<void>;
  updateTaskStatus(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
    update: TaskStatusUpdate,
  ): Promise<boolean>;
  findTask(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
  ): Promise<TaskRecord | undefined>;
  findReceiptByTask(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
  ): Promise<DisclosureReceipt | undefined>;
}

/** Test/local in-memory task & disclosure receipt repository; production uses PostgresTaskRepository. */
export class InMemoryTaskRepository implements TaskRepository {
  private readonly tasks = new Map<string, TaskRecord>();
  private readonly receipts = new Map<string, DisclosureReceipt>();

  async saveTaskAndReceipt(
    _actorUserId: string,
    task: TaskRecord,
    receipt: DisclosureReceipt,
  ): Promise<void> {
    const key = taskKey(task.organizationId, task.projectId, task.id);
    this.tasks.set(key, cloneTask(task));
    this.receipts.set(key, cloneReceipt(receipt));
  }

  async updateTaskStatus(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
    update: TaskStatusUpdate,
  ): Promise<boolean> {
    const key = taskKey(organizationId, projectId, taskId);
    const existing = this.tasks.get(key);
    if (!existing) return false;
    this.tasks.set(
      key,
      cloneTask({
        ...existing,
        status: update.status,
        decisionCode: update.decisionCode,
        ...(update.providerId === undefined ? {} : { providerId: update.providerId }),
        ...(update.modelId === undefined ? {} : { modelId: update.modelId }),
        ...(update.completedAt === undefined ? {} : { completedAt: update.completedAt }),
      }),
    );
    return true;
  }

  async findTask(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
  ): Promise<TaskRecord | undefined> {
    const found = this.tasks.get(taskKey(organizationId, projectId, taskId));
    return found ? cloneTask(found) : undefined;
  }

  async findReceiptByTask(
    _actorUserId: string,
    organizationId: string,
    projectId: string,
    taskId: string,
  ): Promise<DisclosureReceipt | undefined> {
    const found = this.receipts.get(taskKey(organizationId, projectId, taskId));
    return found ? cloneReceipt(found) : undefined;
  }
}

function taskKey(organizationId: string, projectId: string, taskId: string): string {
  return JSON.stringify([organizationId, projectId, taskId]);
}

function cloneTask(task: TaskRecord): TaskRecord {
  return {
    ...task,
    createdAt: new Date(task.createdAt.getTime()),
    ...(task.completedAt === undefined ? {} : { completedAt: new Date(task.completedAt.getTime()) }),
  };
}

function cloneReceipt(receipt: DisclosureReceipt): DisclosureReceipt {
  return {
    ...receipt,
    transformationTypes: [...receipt.transformationTypes],
    categoriesUsed: [...receipt.categoriesUsed],
    categoriesWithheld: [...receipt.categoriesWithheld],
    validationCodes: [...receipt.validationCodes],
    createdAt: new Date(receipt.createdAt.getTime()),
  };
}
