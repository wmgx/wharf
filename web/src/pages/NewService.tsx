import { useEffect } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ServiceNewDialog } from "@/components/ServiceNewDialog";
import { ServicesPage } from "@/pages/services/index";

/** `/services/new` 路由兼容页：渲染服务清单并打开新建/复制/纳管弹窗 */
export function NewServiceRoutePage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();

  const preset = {
    copy: params.get("copy") || undefined,
    server: params.get("server") || undefined,
    import: params.get("import") || undefined,
    recipe: params.get("recipe") || undefined,
  };

  useEffect(() => {
    document.title = "部署服务 · Wharf";
  }, []);

  return (
    <>
      <ServicesPage />
      <ServiceNewDialog preset={preset} onClose={() => navigate("/services", { replace: true })} />
    </>
  );
}
